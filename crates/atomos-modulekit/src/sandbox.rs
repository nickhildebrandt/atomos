// SPDX-License-Identifier: Apache-2.0

//! Somewhere a module may run somebody else's program.
//!
//! What a sandbox *is* belongs to the engine — namespaces, mounts, the two
//! setuid helpers — and a module has no business knowing any of it. What a
//! module needs is the sentence in §15.5: *give it the image, run this, and
//! make the image what the programs made of it.*
//!
//! So this is the interface and the engine has the implementation, for the same
//! reason this crate knows no concrete module (§5): a module written against a
//! trait can be tested against a sandbox that refuses, and the one that builds
//! namespaces is not something a unit test should need.
//!
//! **Only the package module may use this** (§15.5). A second module that
//! wanted to run a program would be a second exception, argued on its own.

use std::collections::BTreeMap;

use crate::rootfs::Rootfs;

/// What a sandbox could not do, in the words it said it in.
///
/// One variant, because a module's answer to all of them is the same: the step
/// failed, and this is what to tell the person.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refusal(pub String);

/// A place to run a program against the image.
pub trait Sandbox: Sync {
    /// Run some programs in order, and make the image what they left behind.
    ///
    /// A list rather than one, because the work is usually a sequence — update
    /// the index, then install — and carrying the tree in and out once for
    /// each of them would cost more than the work does. The first one that
    /// fails is the answer; the rest do not run, and the image is as it was.
    ///
    /// What comes back is what the programs changed, as the filesystem they
    /// ran on recorded it (Q-117) — the kernel's account of their work, not
    /// the sandbox's opinion of it — and the image
    /// [undergoes](Rootfs::undergo) it.
    ///
    /// # Errors
    ///
    /// [`Refusal`], which says whether the sandbox could not be made, a
    /// program refused, or the tree could not be carried across.
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal>;

    /// Whether this sandbox could run anything at all, asked before a build
    /// that needs one starts.
    ///
    /// A sandbox that cannot be made is otherwise found at the first step that
    /// installs packages — after the base image was fetched and the steps
    /// before it ran — and a build that is going to fail should say so before
    /// it does work it will throw away (§13: both paths). What it cannot tell
    /// without running something, it does not claim: ready is not a promise.
    ///
    /// # Errors
    ///
    /// [`Refusal`], saying what is missing and how to get it.
    fn ready(&self) -> Result<(), Refusal> {
        Ok(())
    }

    /// Where the package indexes its programs find are kept from one run to
    /// the next: the shared package cache's. None where every run starts from
    /// none (Q-117).
    fn kept_indexes(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// Whether the package indexes the next run finds are the ones an earlier
    /// step of this build refreshed, and still of the state of the archive
    /// this build established -- so that a step may install from them without
    /// refreshing them again (Q-117). Never true where that cannot be told.
    fn indexes_current(&self) -> bool {
        false
    }

    /// A run just refreshed the package indexes, and finished: what
    /// [`Sandbox::indexes_current`] answers from for the steps after it.
    fn indexes_refreshed(&self) {}
}

/// The sandbox a build has when it has none.
///
/// Every module that does not run programs is unaffected, and the one that
/// does gets a sentence saying so rather than a step that quietly did nothing
/// (§6a).
#[derive(Debug, Default)]
pub struct Refusing;

impl Sandbox for Refusing {
    fn run(
        &self,
        _: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        Err(Refusal(format!(
            "this build has no sandbox, so {} cannot be run. A build that installs packages \
             needs one; one that does not, does not",
            commands
                .first()
                .and_then(|command| command.first())
                .map_or("a program", String::as_str)
        )))
    }

    fn ready(&self) -> Result<(), Refusal> {
        Err(Refusal(
            "this build has no sandbox, and a step installs packages: a build that installs \
             packages needs one"
                .to_owned(),
        ))
    }
}
