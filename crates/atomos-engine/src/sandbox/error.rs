// SPDX-License-Identifier: Apache-2.0

//! Why a sandbox did not do what was asked: setting it up, a program inside,
//! the tree on the way in or out, or what a recipe's programs made.

use super::Unready;

/// Why a sandbox did not do what was asked.
#[derive(Debug, thiserror::Error)]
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

    /// This process cannot map the sandbox's subordinate ids, so no program
    /// runs in it here: a step that installs packages needs its result in
    /// the cache (decision 0055).
    #[error("the sandbox cannot run here: {0}")]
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

    /// A file a recipe's programs made is set-user-ID or set-group-ID, and
    /// its recipe does not declare it: an owner and a set-ID bit enter a
    /// result only as the recipe's data (roadmap M24.6).
    #[error(
        "the recipe's programs made /{path} {what}, which its recipe does not declare: an owner \
         or a set-ID bit enters a result only as the recipe's own data (roadmap M24.6). Declare \
         the path's owner and mode, or build with the project's own switch that leaves the bit off"
    )]
    Undeclared {
        /// The path, in the result.
        path: String,
        /// Which bit it has.
        what: &'static str,
    },

    /// Something a recipe's programs made carries a file capability, which
    /// no recipe can declare: a declaration is an owner and a mode
    /// ([`atomos_modulekit::facility::Declared`]), and a capability a
    /// program set itself enters no result (roadmap M24.6).
    #[error(
        "the recipe's programs gave /{path} a file capability, which a recipe cannot declare: a \
         declaration is an owner and a mode. Build with the project's own switch that sets no \
         capability"
    )]
    Capability {
        /// The path, in the result.
        path: String,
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
}
