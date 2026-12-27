// SPDX-License-Identifier: Apache-2.0

//! The sandbox as the modules' kit asks for it
//! ([`atomos_modulekit::sandbox::Sandbox`]): a grant's commands run, a
//! recipe built and a program asked, each within the room of the step it
//! is lent for; what other builds left beside it said; and whether it is
//! ready, judged by the steps it was set up with.

use atomos_error::said;
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::Rootfs;

use super::said::recipe_said;
use super::{HANDED, Sandbox, Shape, Times};

impl atomos_modulekit::sandbox::Sandbox for Sandbox {
    /// What other builds left beside this sandbox that it could not take
    /// away (decision 0042): a killed package build's files under
    /// subordinate ids, which only a warden given those ids takes away,
    /// where none can be given them -- under `no_new_privs` above all. Left
    /// where they are rather than refusing this sandbox, which builds a
    /// recipe all the same (roadmap M24.6): never silently, the path
    /// and how to take it away said.
    fn left_behind(&self) -> Vec<atomos_config::warnings::Warning> {
        self.left
            .iter()
            .map(|said| {
                atomos_config::warnings::Warning::new(
                    &atomos_config::warnings::SANDBOX_LEFTOVER,
                    said.clone(),
                )
            })
            .collect()
    }

    fn run(
        &self,
        image: &mut Rootfs,
        grant: &atomos_modulekit::sandbox::Grant,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        let commands = grant.commands();
        let environment = grant.variables();
        let started = std::time::Instant::now();
        // The environment first, so that the newest line, which the running
        // step shows, is the command.
        atomos_journal::event!(
            Debug,
            &atomos_journal::message::build::SANDBOX_ENVIRONMENT,
            "with the environment {environment:?}, on {} paths",
            image.len()
        );
        for command in commands {
            atomos_journal::event!(
                Debug,
                &atomos_journal::message::build::SANDBOX_COMMAND,
                "in the sandbox, under {grant}: {}",
                command.join(" ")
            );
        }
        let room = roomed(grant)?;
        let times = if grant.at_shipped_times() {
            Times::Shipped
        } else {
            Times::Laid
        };
        let ran = self
            .ran(
                Shape::Packages,
                image,
                commands,
                (environment, room),
                times,
                &[],
            )
            .map_err(|error| atomos_modulekit::sandbox::Refusal(said(&error)));
        atomos_journal::event!(
            Debug,
            &atomos_journal::message::build::SANDBOX_ENDED,
            "the sandbox {} in {:.1?}",
            if ran.is_ok() {
                "handed back what changed"
            } else {
                "refused"
            },
            started.elapsed()
        );
        ran
    }

    fn build(
        &self,
        recipe: &atomos_modulekit::facility::Recipe<'_>,
        grant: &atomos_modulekit::sandbox::Grant,
    ) -> Result<Rootfs, atomos_modulekit::sandbox::Refusal> {
        let room = roomed(grant)?;
        let started = std::time::Instant::now();
        let built = Self::build(self, recipe, grant.commands(), (grant.variables(), room));
        for line in recipe_said(grant, grant.commands(), &built, started.elapsed()) {
            atomos_journal::event!(
                Debug,
                &atomos_journal::message::build::RECIPE_SAID,
                "{line}"
            );
        }
        built.map_err(|error| atomos_modulekit::sandbox::Refusal(said(&error)))
    }

    /// The package cache every build shares: what stays there from one run
    /// to the next.
    fn kept_packages(&self) -> Option<std::path::PathBuf> {
        Some(self.packages())
    }

    /// This build's own archives, beside its tree, which go with it.
    fn archives(&self) -> Option<std::path::PathBuf> {
        Some(self.work.join(HANDED.0))
    }

    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        let running = self.running_now();
        with(&running.iter().copied().collect::<Vec<_>>());
    }

    fn left_running(&self) -> Vec<String> {
        Self::left_running(self)
    }

    fn ask(
        &self,
        image: &mut Rootfs,
        grant: &atomos_modulekit::sandbox::Grant,
    ) -> Result<Vec<u8>, atomos_modulekit::sandbox::Refusal> {
        let command = grant.asked();
        let environment = grant.variables();
        atomos_journal::event!(
            Debug,
            &atomos_journal::message::build::SANDBOX_ASKED,
            "asked in the sandbox, under {grant}: {}",
            command.join(" ")
        );
        Self::ask(self, image, command, (environment, roomed(grant)?))
            .map_err(|error| atomos_modulekit::sandbox::Refusal(said(&error)))
    }

    /// The requirements `build.sandbox` and `build.subordinate-ids`
    /// ([`crate::host`]), judged by the sandbox set up once, every step of
    /// a run's ([`Sandbox::probe`]): refused where a step fails, said with
    /// the row the step is short of. A build holds the refusal against its
    /// first step that is not in the cache and installs packages, and
    /// finishes from the cache where there is none (decision 0055); a recipe
    /// needs none of the subordinate ids ([`Sandbox::build`]).
    fn ready(&self) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        crate::host::sandbox_ready(&self.probe())
            .map_or(Ok(()), |said| Err(atomos_modulekit::sandbox::Refusal(said)))
    }
}

/// The room a grant's programs may write: the room of the step it is lent
/// for. None is refused before anything runs: a step that runs a program
/// says how much it may write (Q-308), and a run without its bound is a
/// tmpfs of half the machine's memory.
fn roomed(
    grant: &atomos_modulekit::sandbox::Grant,
) -> Result<Room, atomos_modulekit::sandbox::Refusal> {
    grant.room().ok_or_else(|| {
        atomos_modulekit::sandbox::Refusal(format!(
            "{grant} came without a room: a step that runs a program says how much its programs \
             may write (`Step::bounded`, Q-308), and this one said nothing, so nothing ran"
        ))
    })
}
