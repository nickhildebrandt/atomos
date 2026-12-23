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

use std::fmt;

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

/// A module's identity: the one name the configuration, the build log, the
/// cache key, the registry and every module that names another use for it.
///
/// A type rather than a string, so that what names a module -- the
/// registry, a module's needs, its `after` list, a step, an error -- can
/// name nothing else (roadmap M3.60, the owner's one dependency model of
/// 2026-12-22 20:19). Each module declares its own once, as a constant,
/// `pub const ID: ModuleId = ModuleId::new("zfs");`, and everything else
/// takes that constant.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleId(&'static str);

impl ModuleId {
    /// The module named `name`: kebab-case, because it is written in YAML
    /// -- lowercase ASCII letters and digits in words joined by single
    /// hyphens, starting with a letter.
    ///
    /// # Panics
    ///
    /// Where `name` is not kebab-case. Declared as a constant, as every
    /// module declares its own, that is an error of compiling, never of a
    /// build.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        assert!(kebab_case(name.as_bytes()), "a module's name is kebab-case");
        Self(name)
    }

    /// The name, as the configuration and the build log write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.0
    }
}

/// Whether `name` is kebab-case: words of lowercase ASCII letters and
/// digits, joined by single hyphens, the first starting with a letter.
const fn kebab_case(name: &[u8]) -> bool {
    if name.is_empty() || !name[0].is_ascii_lowercase() || name[name.len() - 1] == b'-' {
        return false;
    }
    let mut at = 0;
    while at < name.len() {
        let byte = name[at];
        let word = byte.is_ascii_lowercase() || byte.is_ascii_digit();
        let joint = byte == b'-' && name[at - 1] != b'-';
        if !word && !joint {
            return false;
        }
        at += 1;
    }
    true
}

impl fmt::Display for ModuleId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl fmt::Debug for ModuleId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // As the name it is, which is what a reader of a failed test or a
        // log looks for.
        fmt::Debug::fmt(self.0, formatter)
    }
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
        module: ModuleId,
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
        module: ModuleId,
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
        module: ModuleId,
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
        module: ModuleId,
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
        module: ModuleId,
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
        module: ModuleId,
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
        module: ModuleId,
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
        module: ModuleId,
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
        module: ModuleId,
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
    pub fn tree(module: ModuleId, doing: impl Into<String>, source: crate::rootfs::Error) -> Self {
        Self::Tree {
            module,
            doing: doing.into(),
            source: Box::new(source),
        }
    }
}

/// One piece of the standard library.
pub trait Module: Sync {
    /// The module's identity: its own constant, `ID`.
    fn id(&self) -> ModuleId;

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
    /// A module this one needs on its machine is not named here as well: a
    /// need there orders as an `after` does ([`Module::same_machine`]). One
    /// it needs in its project may be: a need in the project orders
    /// nothing, and this orders it where both are on one machine.
    ///
    /// [`Step::reads`]: crate::step::Step::reads
    /// [`Step::writes`]: crate::step::Step::writes
    fn after(&self) -> &'static [ModuleId] {
        &[]
    }

    /// The modules this one needs on its own machine (Q-464): wherever it is
    /// on a machine, each of them is there too, pulled in where the
    /// configuration does not ask for it, and the first of them a build
    /// writes is finished before this one's steps start.
    ///
    /// The one way a module depends on another (the owner, 2026-12-22
    /// 20:19: one dependency model; 20:21: what one needs comes with it).
    /// Only what this module cannot work without on every machine it is on:
    /// a need that holds for some configurations and not for others is no
    /// need, because the closure it is pulled in by would then put on a
    /// machine what its build leaves out. Conflicts are never declared:
    /// they come from the claims of what the modules write (decision 0275).
    ///
    /// The registry closes the machine's modules over these
    /// ([`crate::registry::Registry::instances`]), refuses needs that go
    /// round, and refuses removing a module another one needs
    /// ([`crate::instances::Instances::without`], Q-488).
    fn same_machine(&self) -> &'static [ModuleId] {
        &[]
    }

    /// The modules this one needs on some machine of its project, its own
    /// or another (Q-464): a dashboard and the metrics store it reads.
    ///
    /// Nothing is placed across machines: where no machine of the project
    /// has one of them, `validate` and every build refuse the project,
    /// naming the machine best suited to carry it
    /// ([`crate::registry::Registry::in_project`]). A module named here is
    /// not one this module needs on its machine too: that need is in its
    /// project wherever the module is.
    fn in_project(&self) -> &'static [ModuleId] {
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
    use proptest::prelude::*;

    use super::{Error, ModuleId, kebab_case};
    use crate::sandbox::Refusal;

    #[test]
    fn a_download_not_had_names_its_module_and_its_name_and_says_why_beneath() {
        let error = Error::download(
            ModuleId::new("geo"),
            "dbip-country-lite",
            Refusal("gone".to_owned()),
        );
        assert_eq!(
            atomos_error::said(&error),
            "geo: the download dbip-country-lite: gone"
        );
    }

    /// Requirement: a module's name is kebab-case, as YAML writes it
    /// (the trait's `id`). Technique: partition and
    /// boundary -- the empty name, one letter, a digit or a hyphen first, a
    /// hyphen last or doubled, a capital, an underscore. Oracle: the
    /// grammar `[a-z][a-z0-9]*(-[a-z0-9]+)*`.
    #[test]
    fn a_name_is_kebab_case_and_nothing_else() {
        for name in ["a", "zfs", "system-file", "systemd-unit", "ipv6", "a-1-b"] {
            assert!(kebab_case(name.as_bytes()), "{name}");
            assert_eq!(ModuleId::new(name).word(), name);
        }
        for name in [
            "",
            "-a",
            "a-",
            "a--b",
            "1a",
            "Zfs",
            "system_file",
            "a b",
            "zf\u{e9}",
        ] {
            assert!(!kebab_case(name.as_bytes()), "{name:?}");
        }
    }

    #[test]
    #[should_panic(expected = "a module's name is kebab-case")]
    fn a_name_that_is_not_kebab_case_is_no_module_s() {
        let _ = ModuleId::new("Not_Kebab");
    }

    /// Requirement: an identity says its name, and only its name, wherever
    /// it is shown. Technique: example, one identity through both formats.
    /// Oracle: the name it was made from.
    #[test]
    fn an_identity_shows_its_name() {
        let id = ModuleId::new("storage");
        assert_eq!(id.to_string(), "storage");
        assert_eq!(format!("{id:?}"), "\"storage\"");
    }

    proptest! {
        /// Requirement: kebab-case as the grammar says it. Technique:
        /// property over generated words. Oracle: the regular grammar,
        /// built independently from words and hyphens.
        #[test]
        fn words_joined_by_single_hyphens_are_kebab_case(
            words in prop::collection::vec("[a-z][a-z0-9]{0,5}", 1..4),
            digits in "[0-9a-z]{1,4}",
        ) {
            let name = words.join("-");
            prop_assert!(kebab_case(name.as_bytes()));
            let tail = format!("{name}-{digits}");
            prop_assert!(kebab_case(tail.as_bytes()));
            let doubled = format!("{name}--{digits}");
            prop_assert!(!kebab_case(doubled.as_bytes()));
        }
    }
}
