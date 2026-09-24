// SPDX-License-Identifier: Apache-2.0

//! Somewhere a module may run somebody else's program.
//!
//! What a sandbox *is* belongs to the engine — namespaces, mounts, the two
//! setuid helpers — and a module has no business knowing any of it. What a
//! module needs is the sentence in §15.5: *give it the image, run this, and
//! tell me what the image became.*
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
    /// Run a program, and answer with the image it left behind.
    ///
    /// The whole image, not what changed: what the program did to the tree is
    /// the tree afterwards, and anything else would be the sandbox having an
    /// opinion about somebody else's work.
    ///
    /// # Errors
    ///
    /// [`Refusal`], which says whether the sandbox could not be made, the
    /// program refused, or the tree could not be carried across.
    fn run(
        &self,
        image: &Rootfs,
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Rootfs, Refusal>;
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
        _: &Rootfs,
        command: &[String],
        _: &BTreeMap<String, String>,
    ) -> Result<Rootfs, Refusal> {
        Err(Refusal(format!(
            "this build has no sandbox, so {} cannot be run. A build that installs packages \
             needs one; one that does not, does not",
            command.first().map_or("a program", String::as_str)
        )))
    }
}
