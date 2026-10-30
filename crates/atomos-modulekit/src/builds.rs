// SPDX-License-Identifier: Apache-2.0

//! What a step builds (Q-252, Q-253): an app's source, built in an
//! environment of its own by the app's build command, and its artifact
//! handed back -- and the runtime it is built and run on, fetched by the
//! build and verified against its project's key (Q-168).
//!
//! The building is the build's: the environment -- the build's base image,
//! the runtime in it -- the sandbox the command runs in, and what of it is
//! taken out. A module says what to build and is handed the result as data,
//! as it is handed a container's image ([`crate::images`]). Nothing else of
//! the environment reaches the image.

use crate::Rootfs;
use crate::material::Pinned;
use crate::rootfs::Entry;
use crate::sources::Source;

/// What a module does to an environment before the source is copied into
/// it: the packages a toolchain builds with, installed there -- and in no
/// image -- by the one module that installs packages. Why it failed, in
/// words.
pub type Prepare<'a> = &'a dyn Fn(&mut Rootfs) -> Result<(), String>;

/// What to build.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// The runtime it is built on, by its name, and the release the build
    /// is pinned to.
    pub runtime: (&'a str, &'a Pinned),
    /// Its source: each path under it, and what is there, as the walk
    /// beside the configuration read it.
    pub source: &'a [(String, Source)],
    /// How it is built: what a shell runs in the source's copy.
    pub command: &'a str,
    /// How it is tested, where the build is: what a shell runs there after
    /// the build, on what it left. Its failure is the build's.
    pub test: Option<&'a str>,
    /// What the build leaves that is taken: a file or a folder, under the
    /// source.
    pub artifact: &'a str,
    /// What of the image the runtime needs beside the base image, by path
    /// below the root: the files of the packages its program is installed
    /// with -- Node's `libatomic1` -- as the image's packages hold them.
    pub given: &'a [(String, Entry)],
    /// What is done to the environment before the source is copied into it,
    /// where anything is: [`Prepare`].
    pub prepare: Option<Prepare<'a>>,
}

impl std::fmt::Debug for Request<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Request")
            .field("runtime", &self.runtime)
            .field("source", &self.source.len())
            .field("command", &self.command)
            .field("test", &self.test)
            .field("artifact", &self.artifact)
            .field("given", &self.given.len())
            .field("prepared", &self.prepare.is_some())
            .finish()
    }
}

/// Where a module gets what a step builds.
pub trait Builds: Sync {
    /// The files of `runtime` as `pin` names its release, by path below its
    /// own root, its program under `bin/`: fetched and verified now, or as the
    /// build kept them.
    ///
    /// # Errors
    ///
    /// Why there are none, in words, for the step's failure.
    fn runtime(&self, runtime: &str, pin: &Pinned) -> Result<Vec<(String, Entry)>, String>;

    /// `request` built: its artifact, by path below it -- a file's own name
    /// where it is one file.
    ///
    /// # Errors
    ///
    /// Why it was not built, in words -- the build command's own among them.
    fn built(&self, request: &Request<'_>) -> Result<Vec<(String, Entry)>, String>;
}

/// What a build that builds nothing answers.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoBuilds;

impl Builds for NoBuilds {
    fn runtime(&self, runtime: &str, _: &Pinned) -> Result<Vec<(String, Entry)>, String> {
        Err(format!(
            "{runtime}: this build fetches no runtime -- no step said it is built on one"
        ))
    }

    fn built(&self, request: &Request<'_>) -> Result<Vec<(String, Entry)>, String> {
        Err(format!(
            "{}: this build builds nothing -- no step said it builds an app",
            request.artifact
        ))
    }
}
