// SPDX-License-Identifier: Apache-2.0

//! What a module is given while it works.
//!
//! Three things, and they are three because they are three different kinds of
//! thing: the **image** it is building, the **tree the configuration came
//! with**, and a **sandbox** for the one module whose work is running somebody
//! else's program.
//!
//! Handed over together rather than as three arguments, so that what a module
//! is given can grow — the cache, a log, whatever a later paragraph asks for —
//! without every module in the standard library changing shape for it.

use crate::builds::Builds;
use crate::images::Images;
use crate::rootfs::Rootfs;
use crate::sandbox::Sandbox;
use crate::sources::Sources;

/// The build, from inside a module.
pub struct Build<'a> {
    /// The image, as every step before this one left it.
    pub image: &'a mut Rootfs,
    /// The files the configuration shipped beside itself. Reading them is
    /// allowed here and nowhere else: a plan has to be derivable without a
    /// filesystem, and doing the work cannot be.
    pub sources: &'a Sources,
    /// Where a program may be run against the image (§15.5). A build that has
    /// no sandbox has one that refuses, which is an answer rather than a
    /// silence.
    pub sandbox: &'a dyn Sandbox,
    /// Which module wrote which path, up to the step before this one.
    ///
    /// What a module that runs somebody else's software compares against, so
    /// that a package replacing one of our files is a build that stops rather
    /// than an image nobody looks at (§12).
    pub written: &'a crate::Written,
    /// The container images the build fetched, for a step that says it
    /// writes them (Q-142).
    pub images: &'a dyn Images,
    /// What a step builds, and the runtimes it is built on (Q-252, Q-168).
    pub builds: &'a dyn Builds,
}

impl std::fmt::Debug for Build<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Build")
            .field("image", &self.image.len())
            .field("sources", &self.sources.root())
            .finish_non_exhaustive()
    }
}
