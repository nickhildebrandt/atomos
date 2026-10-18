// SPDX-License-Identifier: Apache-2.0

//! What a build says while it happens, for whoever is watching it.
//!
//! A build takes a minute, and a minute of nothing on a terminal is a minute of
//! wondering whether it hangs. So a build works out every stage it will go
//! through before it begins the first -- the base image, the archive, each
//! step of the plan, the packing, each file it writes -- as its [`Stages`],
//! and says to the [`Progress`] its caller hands it as each begins and ends.
//! The command line draws that as the route; a test records it; a caller that
//! wants nothing passes [`Silent`].
//!
//! Not the log. What this says is a fixed set of moments, for a person
//! watching; what a build says for a person working out what it did goes
//! through `tracing`.

use atomos_config::schema::Artefact;

use crate::plan::Plan;

/// How a stage ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// Its result was in the cache.
    FromTheCache,
    /// It ran.
    Ran,
}

/// Whoever is watching a build.
///
/// Both methods have a body that does nothing, so a watcher says only what it
/// wants to hear about. A stage that began and did not end is the one the
/// build failed in: the error says why.
pub trait Progress: Sync {
    /// A stage began: its place among the [`Stages`], counting from nought.
    fn began(&self, stage: usize) {
        let _ = stage;
    }

    /// A stage ended.
    fn ended(&self, stage: usize, how: Ended) {
        let _ = (stage, how);
    }
}

/// Nobody watching.
#[derive(Debug, Default, Clone, Copy)]
pub struct Silent;

impl Progress for Silent {}

/// Every stage of one build, in the order it goes through them, known before
/// the first begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stages {
    names: Vec<String>,
    pub(crate) at: At,
}

/// Where each stage is among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct At {
    /// Asking whether the sandbox can be made, for a plan that installs.
    pub(crate) sandbox: Option<usize>,
    pub(crate) fetch: usize,
    pub(crate) release: usize,
    pub(crate) indexes: usize,
    pub(crate) rescue: usize,
    /// The plan's first step; the rest follow it.
    pub(crate) steps: usize,
    pub(crate) kernel: usize,
    /// Putting the vault and the keyring in, for a vault that opens at boot.
    pub(crate) vault: Option<usize>,
    /// Fitting a test image out, for a test.
    pub(crate) fitting: Option<usize>,
    pub(crate) audit: usize,
    pub(crate) inventory: usize,
    pub(crate) pack: usize,
    pub(crate) boot: usize,
    /// The first file written; one stage per format.
    pub(crate) outputs: usize,
}

impl Stages {
    /// The stages of a build of this plan, carrying a vault or not -- and with
    /// it `atomos-dyndns`, whose secret the keyring gives it, or not --
    /// fitted out for a test or not, written in these formats.
    pub(crate) fn of(
        plan: &Plan,
        (vaulted, dyndns): (bool, bool),
        test: bool,
        artefacts: &[Artefact],
    ) -> Self {
        let mut names = Vec::new();
        let mut next = |name: String| {
            names.push(name);
            names.len() - 1
        };
        let sandbox = plan
            .installs()
            .then(|| next("Check build sandbox".to_owned()));
        let fetch = next(format!("Fetch base image {}", crate::bootstrap::BASE_IMAGE));
        let release = next("Verify signed Debian archive release".to_owned());
        let indexes = next("Read package indexes".to_owned());
        let rescue = next("Fetch rescue shell (busybox-static)".to_owned());
        let steps = names.len();
        names.extend(
            plan.steps
                .iter()
                .map(|planned| planned.step.summary.clone()),
        );
        let mut next = |name: String| {
            names.push(name);
            names.len() - 1
        };
        let kernel = next("Extract kernel for boot image".to_owned());
        let vault = vaulted.then(|| {
            next(if dyndns {
                "Install the vault, the keyring that opens it and atomos-dyndns".to_owned()
            } else {
                "Install the vault and the keyring that opens it".to_owned()
            })
        });
        let fitting = test.then(|| next("Install test daemon and expectations".to_owned()));
        let audit = next("Audit root filesystem for shipping".to_owned());
        let inventory = next("Record installed packages".to_owned());
        let pack = next("Compress root filesystem (squashfs, zstd)".to_owned());
        let boot = next("Assemble initramfs and unified kernel image".to_owned());
        let outputs = names.len();
        names.extend(
            artefacts
                .iter()
                .filter(|artefact| **artefact != Artefact::LiveInstaller)
                .map(|artefact| format!("Write {}", artefact.described())),
        );
        Self {
            names,
            at: At {
                sandbox,
                fetch,
                release,
                indexes,
                rescue,
                steps,
                kernel,
                vault,
                fitting,
                audit,
                inventory,
                pack,
                boot,
                outputs,
            },
        }
    }

    /// What each stage is called, in order.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.names
    }
}

/// A part of a build's progress whose stages are counted from `first`: the
/// steps of the plan are its own count to the run, and a place among the
/// stages to whoever watches.
pub(crate) struct Shifted<'a> {
    pub(crate) first: usize,
    pub(crate) to: &'a dyn Progress,
}

impl Progress for Shifted<'_> {
    fn began(&self, stage: usize) {
        self.to.began(self.first + stage);
    }

    fn ended(&self, stage: usize, how: Ended) {
        self.to.ended(self.first + stage, how);
    }
}

/// Go through one stage: say it began, do it, and say it ended -- unless it
/// failed, which the error says.
pub(crate) fn stage<T, E>(
    progress: &dyn Progress,
    at: usize,
    work: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    progress.began(at);
    let done = work()?;
    progress.ended(at, Ended::Ran);
    Ok(done)
}
