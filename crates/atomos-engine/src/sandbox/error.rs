// SPDX-License-Identifier: Apache-2.0

//! Why a sandbox did not do what was asked: setting it up, a program inside,
//! the tree on the way in or out, or what a recipe's programs made; and
//! the one way a step that failed says the sandbox unavailable.

use super::{Step, Unready};

atomos_error::error! {
    /// Why a sandbox did not do what was asked.
    #[derive(Debug)]
    pub enum Error {
        /// Something on the way in or out of the tree.
        #[error("the sandbox at {path}")]
        Io {
            /// Where it was working.
            path: String,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },

        /// A namespace could not be made, or could not be given ids.
        ///
        /// The common causes are worth naming: a kernel with unprivileged user
        /// namespaces turned off, and -- on the package path -- a range of ids
        /// `newuidmap` or `newgidmap` would not map.
        #[error("the sandbox could not be set up: {why}")]
        Unavailable {
            /// What was missing, and what to do about it.
            why: String,
        },

        /// A recipe's build could not be given its jobs: the run has no job
        /// server, or no token of it could be had ([`crate::jobs`]).
        #[error("the recipe's build could not be given its jobs")]
        Jobs(#[from] crate::jobs::Error),

        /// A step of the set-up the kernel or a helper refused: the same as
        /// [`Self::Unavailable`], with which step it was and what the kernel
        /// answered kept, for the probe to name ([`super::Sandbox::probe`]).
        #[error("{}: the sandbox could not be set up: {why}", step.requirement())]
        SetUp {
            /// Which.
            step: Step,
            /// What the kernel answered, where it was a system call.
            errno: Option<i32>,
            /// What was refused, and why.
            why: String,
        },

        /// This process cannot map the sandbox's subordinate ids, so no program
        /// runs in it here: a step that installs packages needs its result in
        /// the cache (decision 0055).
        #[error("build.subordinate-ids: the sandbox cannot run here: {0}")]
        Unready(Unready),

        /// The program inside said no.
        #[error("{program} in the sandbox: {status}")]
        Refused {
            /// What was run.
            program: String,
            /// How it ended.
            status: String,
        },

        /// The process the programs ran under ended badly, and said why itself,
        /// which the build says before this.
        #[error("the sandbox's first process ended {status}")]
        FirstProcess {
            /// How it ended.
            status: String,
        },

        /// The programs' own process ended badly, and said why itself.
        #[error("the programs' process ended {status}")]
        Programs {
            /// How it ended.
            status: String,
        },

        /// A recipe declares a file set-user-ID or set-group-ID, which no file
        /// of an image is (decision 0325): a recipe's declaration is an owner
        /// and a mode, and a privilege is given otherwise.
        #[error(
            "the recipe declares /{path} {what}, and no file of an image raises a privilege \
             (decision 0325): declare its mode without the bit, and give what needs the privilege a \
             service of its own whose manifest grants the capability it needs"
        )]
        DeclaredSetId {
            /// The path declared.
            path: String,
            /// Which bits the declaration has.
            what: &'static str,
        },

        /// A recipe declares one path twice -- spelled with and without its
        /// leading slash -- and a path has one owner and one mode.
        #[error("the recipe declares /{path} twice, and a path has one owner and one mode")]
        DeclaredTwice {
            /// The path declared.
            path: String,
        },

        /// A recipe declares an owner and mode for another name of a file, which
        /// has the owner and mode of the file: declared by its first name, the
        /// one the result holds it at.
        #[error(
            "the recipe declares an owner and mode for /{path}, which is another name of /{first}: \
             one file has one owner and one mode, declared by its first name"
        )]
        DeclaredLink {
            /// The path declared.
            path: String,
            /// The file's first name, where the result holds it.
            first: String,
        },

        /// A recipe declares an owner and mode for a path its programs did not
        /// make: a declaration nothing in the result answers to.
        #[error(
            "the recipe declares an owner and mode for /{path}, and its programs made nothing there"
        )]
        Unmade {
            /// The path declared.
            path: String,
        },

        /// The layer below the programs' tree changed while they ran. They
        /// write to the layer above it, so they reached past what the sandbox
        /// gives them, and nothing of the run is kept.
        #[error(
            "the layer below the programs changed while they ran: {difference}. They write to the \
             layer above it, so what they did is not to be trusted, and nothing of it is kept"
        )]
        LowerLayerChanged {
            /// The first name in it that is not as it was.
            difference: String,
        },

        /// A run that failed, and what its programs had written of their room
        /// by then: whether they filled it, which is why a program fails that
        /// says no more than that a write failed (Q-308).
        #[error("{}. {said}", atomos_error::said(failed.as_ref()))]
        Held {
            /// How the run failed, said with its causes: in the message, before
            /// what the programs held, rather than as its source.
            failed: Box<Error>,
            /// What they held of their room, as [`super::room::said`] says it.
            said: String,
        },

        /// The build machine's kernel is older than the floor (Q-308): a
        /// recipe's build is told it runs on the floor and given its calls, and
        /// some of them this kernel lacks.
        #[error(
            "the build machine runs Linux {release}, and a recipe's build is given the calls of \
             Linux {floor}: it builds on Linux {floor} or later (Q-308)"
        )]
        BelowTheFloor {
            /// The running kernel's release, as `uname(2)` names it.
            release: String,
            /// The floor's release.
            floor: String,
        },
    }
}

/// The sandbox unavailable: `what` could not be done, and `error` is why,
/// said with every cause under it (§5d rule 39).
pub(super) fn unavailable(what: impl std::fmt::Display, error: &dyn std::error::Error) -> Error {
    Error::Unavailable {
        why: format!("{what}: {}", atomos_error::said(error)),
    }
}

/// A step of the sandbox's that failed, said as [`unavailable`] says it:
/// `map_err` with it, written once rather than as a closure at every step.
pub(super) trait OrUnavailable<T> {
    /// The value, or the sandbox unavailable: `what` could not be done.
    fn or_unavailable(self, what: impl std::fmt::Display) -> Result<T, Error>;
}

impl<T, E: std::error::Error> OrUnavailable<T> for Result<T, E> {
    fn or_unavailable(self, what: impl std::fmt::Display) -> Result<T, Error> {
        self.map_err(|error| unavailable(what, &error))
    }
}

/// A step on the way in or out of the tree that failed at a path, said as
/// [`Error::Io`] says it: `map_err` with it, written once rather than as a
/// closure at every step, as [`OrUnavailable`] is.
pub(super) trait At<T> {
    /// The value, or the sandbox's failure at `path`, with what the system
    /// said.
    fn at(self, path: impl std::fmt::Display) -> Result<T, Error>;
}

impl<T, E: Into<std::io::Error>> At<T> for Result<T, E> {
    fn at(self, path: impl std::fmt::Display) -> Result<T, Error> {
        self.map_err(|source| Error::Io {
            path: path.to_string(),
            source: source.into(),
        })
    }
}
