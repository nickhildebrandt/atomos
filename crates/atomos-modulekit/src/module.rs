// SPDX-License-Identifier: Apache-2.0

//! What a module is, and what the engine may ask of it.
//!
//! Two questions, and they are asked at different times. **Before anything is
//! built**, the engine asks every module what the configuration asks of it,
//! and gets steps back — that is the plan, and it is a pure function of the
//! parsed configuration. **Then**, for each step that is not already in the
//! cache, it asks the module to do that one thing.
//!
//! Keeping the two apart is what makes a build predictable: the plan can be
//! derived, printed and compared without a filesystem, a network or a
//! sandbox, and a step that is cached is a step whose module is never asked to
//! run at all.

use atomos_config::schema::Config;

use crate::build::Build;
use crate::material::Generated;
use crate::migration::Migrations;
use crate::step::Step;

/// A program of atomos's own that a module runs on the machine, and the mode
/// the image holds it with: the image carries it, where the table of
/// programs puts it ([`atomos_programs::Program::path`]), because a module
/// that the configuration turns on runs it -- the one condition, said by the
/// module that writes the units starting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Runs {
    /// The program, a row of the table.
    pub program: &'static atomos_programs::Program,
    /// Its mode in the image: `0o755`, or `0o700` for a program root's alone
    /// runs.
    pub mode: u32,
}

/// What went wrong inside a module.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The configuration asks for something this module cannot do.
    ///
    /// Not a validation error — the configuration is valid, and this module
    /// cannot serve it. Saying which module and what it cannot do is the
    /// difference between a bug report and a shrug (§6).
    #[error("{module}: {problem}")]
    Unsupported {
        /// Which module.
        module: &'static str,
        /// What it cannot do, and what to do instead.
        problem: String,
    },

    /// Something the configuration referred to could not be read.
    ///
    /// The check step resolves every path a configuration names, so this is
    /// almost always a file that moved between the check and the build (§6).
    #[error("{module}: {doing}")]
    Source {
        /// Which module.
        module: &'static str,
        /// What it was doing, in words.
        doing: String,
        /// What the tree said.
        #[source]
        source: Box<crate::sources::Error>,
    },

    /// A program the module ran in the sandbox refused (§15.5).
    #[error("{module}: {doing}")]
    Sandboxed {
        /// Which module.
        module: &'static str,
        /// What it was doing, in words.
        doing: String,
        /// What the sandbox said.
        #[source]
        source: Box<crate::sandbox::Refusal>,
    },

    /// A download the step takes could not be had as it is pinned
    /// ([`crate::download`]).
    #[error("{module}: the download {name}")]
    Download {
        /// Which module.
        module: &'static str,
        /// The download, by its name.
        name: String,
        /// What the build said.
        #[source]
        source: Box<crate::sandbox::Refusal>,
    },

    /// A file of the image's account databases holds a line that is no
    /// entry (decision 0290): a module adds an account only to a file it
    /// reads whole, so that no entry it looks for hides in a line it
    /// cannot read.
    #[error("{module}: the image's {file} cannot be added to; correct or remove the line")]
    Accounts {
        /// Which module.
        module: &'static str,
        /// The file, `/etc/passwd` or `/etc/group`.
        file: &'static str,
        /// Its line that is no entry, and why.
        #[source]
        source: Box<atomos_accounts::Malformed>,
    },

    /// The tree refused something the module asked of it.
    ///
    /// Always a mistake in the module rather than in the configuration: the
    /// paths a module writes are the module's own, so a refusal names the
    /// module that has to change.
    #[error("{module}: {doing}")]
    Tree {
        /// Which module.
        module: &'static str,
        /// What it was doing, in words.
        doing: String,
        /// What the tree said. Boxed because a refusal carries the path, the
        /// component and what was in the way, and a `Result` is not the place
        /// to pay for that on the side that succeeds.
        #[source]
        source: Box<crate::rootfs::Error>,
    },
}

impl Error {
    /// A source that could not be read, with what the module wanted it for.
    pub fn source(
        module: &'static str,
        doing: impl Into<String>,
        source: crate::sources::Error,
    ) -> Self {
        Self::Source {
            module,
            doing: doing.into(),
            source: Box::new(source),
        }
    }

    /// A refusal from the sandbox, with what the module wanted it for.
    pub fn sandboxed(
        module: &'static str,
        doing: impl Into<String>,
        source: crate::sandbox::Refusal,
    ) -> Self {
        Self::Sandboxed {
            module,
            doing: doing.into(),
            source: Box::new(source),
        }
    }

    /// A download that could not be had, by its name: what
    /// [`crate::build::Build::downloaded`] refused.
    pub fn download(
        module: &'static str,
        name: impl Into<String>,
        source: crate::sandbox::Refusal,
    ) -> Self {
        Self::Download {
            module,
            name: name.into(),
            source: Box::new(source),
        }
    }

    /// A refusal from the tree, with what the module was doing at the time.
    pub fn tree(
        module: &'static str,
        doing: impl Into<String>,
        source: crate::rootfs::Error,
    ) -> Self {
        Self::Tree {
            module,
            doing: doing.into(),
            source: Box::new(source),
        }
    }
}

/// One piece of the standard library.
pub trait Module: Sync {
    /// The name the configuration and the build log use.
    ///
    /// Kebab-case, because it is written in YAML.
    fn id(&self) -> &'static str;

    /// What invalidates this module's cached results (§13).
    ///
    /// **Not written by hand.** It used to be, and a number raised by hand is a
    /// number somebody forgets at eleven at night — with a failure that is
    /// silent and looks like the code not working. The standard library
    /// computes it at compile time from the module's own source, the modules it
    /// calls, the crates underneath and the package version, which makes the
    /// whole class of mistake impossible rather than caught.
    ///
    /// A module outside this project can return whatever it likes; what it
    /// must not do is return a constant it then has to remember to change.
    fn cache_epoch(&self) -> u64;

    /// Whether this module's steps can install packages (Q-082).
    ///
    /// The results of every step from the first one that does are kept under
    /// the state of the archive as well as under their key, so that a security
    /// update reaches them (§13). **Not written by hand** either: the standard
    /// library works it out at compile time from whether a module reaches the
    /// package module, the same way it works out the epoch. A module that
    /// installs only sometimes answers yes — answering no for a module that
    /// does install is the silent pin this exists to prevent.
    fn installs_packages(&self) -> bool;

    /// Whether this module's steps sign what they install with the
    /// operator's Secure Boot db key ([`crate::facility::Facility::sign_module`]).
    ///
    /// The result of such a step is kept under the key's certificate as
    /// well as under its own key, so that a step signed with one key is not
    /// served to a build with another.
    fn signs_kernel_modules(&self) -> bool {
        false
    }

    /// Whether this module's steps build from source in the build facility
    /// ([`crate::facility::Facility`], decision 0056): every module that
    /// signs a kernel module it built, and one that compiles a program of
    /// its own -- the XDP program's (decision 0086). A build gives the
    /// facility only where a step of its plan asks for it.
    fn builds_from_source(&self) -> bool {
        self.signs_kernel_modules()
    }

    /// What to ask about the outside this module installs from, if it
    /// installs from one (Q-079).
    ///
    /// Asked once per build, before any step runs, and only when some step
    /// installs packages. Nothing for almost every module; the one that
    /// talks to the archive says which signed files to fetch and the keys it
    /// carries to check them with, and the engine fetches and checks them.
    fn upstream(&self) -> Option<crate::upstream::Upstream> {
        None
    }

    /// Paths this module writes and expects somebody else to replace.
    ///
    /// Empty for almost every module, and that is the point: a file this
    /// project writes is this project's, and a package that takes one is a
    /// build that stops (§12). Where a replacement is genuinely expected — a
    /// path a distribution's own `tmpfiles` rule owns, say — it is declared
    /// **here**, in the module that wrote the file, because this is where
    /// somebody reading the code asks why that path is special.
    ///
    /// Each entry is a path as the image keys it, without a leading slash.
    fn replaceable(&self) -> &'static [&'static str] {
        &[]
    }

    /// The units Debian's packages ship whose starting this module decides
    /// (Q-398): a daemon it runs as its package enables it or under a unit
    /// of its own, or one it keeps from running.
    ///
    /// A plain package brings programs, and a service runs only through a
    /// module: after every install the package facility takes back every
    /// link a package's script made to start a unit, and a module that runs
    /// the unit makes its link itself. What this says is which module that
    /// is -- so that a build that leaves a unit disabled names the module
    /// that runs it, and says nothing where a module of the build decided.
    ///
    /// Each entry is a unit's name, `wpa_supplicant.service`; empty for almost
    /// every module.
    fn package_units(&self) -> &'static [&'static str] {
        &[]
    }

    /// Modules whose steps must all be finished before any of this one's.
    ///
    /// The fallback, not the order: where a build's steps run is worked out
    /// from what each declares it reads and writes ([`Step::reads`],
    /// [`Step::writes`], Q-106), and this says what no read or write can --
    /// today, that a module whose code this one calls is registered. An entry
    /// says why in a comment beside it, because an order nothing explains is
    /// an order nobody can change.
    ///
    /// [`Step::reads`]: crate::step::Step::reads
    /// [`Step::writes`]: crate::step::Step::writes
    fn after(&self) -> &'static [&'static str] {
        &[]
    }

    /// Every program of atomos's own this module runs for some
    /// configuration, each with the mode the image holds it with: what a
    /// release puts beside the command line for it, whatever the
    /// configuration (decision 0069). Nothing, for most modules.
    fn programs(&self) -> &'static [Runs] {
        &[]
    }

    /// Whether this module runs `program`, one of its [`Module::programs`],
    /// for `config`: the condition its units are written on, and the image
    /// carries the program beside the system for it.
    ///
    /// A pure function of the configuration, as [`Module::steps`] is: the
    /// command line reads the programs it runs before anything is built,
    /// and the engine lays exactly these ([`crate::registry::Registry::runs`]).
    fn runs(&self, _config: &Config, _program: &atomos_programs::Program) -> bool {
        false
    }

    /// The state this module keeps, and how it moves from one generation
    /// to the next ([`crate::migration`], roadmap M16.1): the components it
    /// owns, their migrations, and the applications it wraps.
    ///
    /// Nothing for almost every module. Like [`Module::steps`] it declares
    /// and runs nothing: the planner composes every module's declarations
    /// into a plan, and the registry refuses those that do not hold
    /// together ([`crate::migration::check`]).
    fn migrations(&self) -> Migrations {
        Migrations::new()
    }

    /// What this configuration asks of this module.
    ///
    /// A pure function: no filesystem, no clock, no network. The plan has to
    /// be derivable and comparable without building anything, and a step whose
    /// inputs depend on the machine would cache against the wrong key.
    ///
    /// Returning nothing is the normal answer for a configuration that does
    /// not mention this module's area.
    ///
    /// The second argument is what the build generated and a configuration
    /// cannot contain — the public half of a key pair, a certificate
    /// ([`crate::material`]). Almost every module ignores it. A module that
    /// uses it puts what it took **into the step**, because that is what makes
    /// the material part of the cache key: a step that looked identical for two
    /// different keys would be served the previous one's result (§13).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a configuration this module cannot serve.
    fn steps(&self, config: &Config, generated: &Generated) -> Result<Vec<Step>, Error>;

    /// Do one step.
    ///
    /// Called only for steps the cache does not already have, and given what to
    /// do and [the build](Build) to do it to: the image as every earlier step
    /// left it, the tree the configuration came with, and a sandbox.
    ///
    /// Reading a file is allowed here and not in the planner: a plan has to be
    /// derivable without a filesystem, and doing the work cannot be. What a
    /// step reads it declares, so that the contents reach the cache key
    /// ([`crate::sources::Need`]).
    ///
    /// # Errors
    ///
    /// [`Error`], naming the module and what it was doing.
    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error>;
}

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::sandbox::Refusal;

    #[test]
    fn a_download_not_had_names_its_module_and_its_name_and_says_why_beneath() {
        let error = Error::download("geo", "dbip-country-lite", Refusal("gone".to_owned()));
        assert_eq!(
            atomos_error::said(&error),
            "geo: the download dbip-country-lite: gone"
        );
    }
}
