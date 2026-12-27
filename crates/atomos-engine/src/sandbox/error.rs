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

    /// A recipe may write more than the build machine's memory and swap
    /// hold together, where it writes it: a file system in memory (Q-308).
    #[error(
        "the recipe may write {space} bytes where it builds, a file system in memory, and this \
         build machine has {at_hand} bytes of memory and swap together (Q-308): build it on a \
         machine with more, or give this one more swap"
    )]
    Space {
        /// The bytes the recipe may write.
        space: u64,
        /// The bytes of memory and swap the machine has.
        at_hand: u64,
    },

    /// A recipe names less space than a mebibyte where it builds; a file
    /// system in memory reads a size of nought as no bound at all.
    #[error(
        "the recipe may write {space} bytes where it builds, below the mebibyte every build is \
         given at least: name a space of a mebibyte or more"
    )]
    NoSpace {
        /// The bytes the recipe names.
        space: u64,
    },
}
