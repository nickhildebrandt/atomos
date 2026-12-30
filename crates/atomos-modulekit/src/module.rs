// SPDX-License-Identifier: Apache-2.0

//! What a module is, and what the engine may ask of it.
//!
//! A module **declares** what a machine's configuration asks of it, as
//! typed resources ([`Module::declare`], [`crate::declare`]; decision
//! 0275): a pure function of its one input, from which the engine derives
//! the steps, their footprints and their order. That is the one form every
//! module moves to.
//!
//! Until each has, a module may still answer the older two questions,
//! asked at different times, as one trait implemented whole ([`Legacy`],
//! reached through [`Module::legacy`]): **before anything is built**, what
//! steps the configuration asks of it ([`Legacy::steps`]) -- pure, as the
//! plan is -- and **then**, for each step that is not already in the cache,
//! to do that one thing ([`Legacy::run`]). Those legacy steps are one
//! action kind of the one plan, with the footprint the module writes by
//! hand and today's chained key; the modules that implement it are the
//! debts of `ci/legacy-modules.tsv`, a list that only shrinks, and the
//! trait goes when it is empty (roadmap M3.218). A module may declare part
//! of its work and plan the rest while it falls.
//!
//! Keeping planning and doing apart is what makes a build predictable: the
//! plan can be derived, printed and compared without a filesystem, a
//! network or a sandbox, and a step that is cached is a step whose module
//! is never asked to run at all.

use std::fmt;

use atomos_config::error::Location;
use atomos_config::expectations::Claimed;
use atomos_config::schema::Config;

use crate::build::Build;
use crate::declare::{Accounts, Declarations, Input};
use crate::material::Generated;
use crate::migration::Migrations;
use crate::proofs::Kept;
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
    /// runs -- less the bits the program's own mode withholds
    /// ([`atomos_programs::Program::mode`]: an undumpable program is not
    /// readable by those who run it), which the engine takes away as it
    /// lays it.
    pub mode: u32,
}

/// A container image of atomos's own service that a module packs: its
/// program alone in a layer of its own, on the release's one base layer
/// (Q-401 as D-20261225-0911 amends it; decision 0371 point 8; roadmap
/// M15.27), packed by the engine beside the system's steps -- never built
/// from a Containerfile, never from another image.
///
/// The program is a row of the table, so that the image is packed from the
/// same program a release carries beside the command line; the user is a
/// number and never root, as Pod Security's `restricted` profile asks of
/// the pod the image runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packs {
    /// Its reference name in the layout's index, which its machine's
    /// container runtime imports it by: the service's, `identity`.
    pub name: &'static str,
    /// The program it runs, laid where the table puts it
    /// ([`atomos_programs::Program::path`]) with the mode the table's
    /// program allows ([`atomos_programs::Program::mode`]).
    pub program: &'static atomos_programs::Program,
    /// The arguments it runs the program with.
    pub arguments: &'static [&'static str],
    /// The user it runs as, by number: never root.
    pub user: std::num::NonZeroU32,
    /// The group it runs as, by number.
    pub group: u32,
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

    /// A resource the module declared could not be realised: its kind's
    /// realiser refused it, or read what its footprint does not declare
    /// (decision 0275 points 1 and 7; roadmap M15.79).
    #[error("{module}: realising {resource}")]
    Realisation {
        /// Which module's declared action.
        module: ModuleId,
        /// The resource, as its canonical term.
        resource: String,
        /// Why it was not realised.
        #[source]
        source: Box<atomos_composition::realise::Refusal>,
    },

    /// The configuration contradicts itself: declarations each valid that
    /// disagree, which `validate` refuses before any build (the catalogue's
    /// `contradiction`) -- met by a module only when it was handed a
    /// configuration no check refused. Not the module's to mend, but the
    /// configuration's.
    #[error("{module}: the configuration contradicts itself: {problem}")]
    Contradiction {
        /// Which module.
        module: ModuleId,
        /// The declarations that disagree, and how.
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

    /// The image's account databases hold a line that is no entry
    /// (decision 0290): they are read whole, so that no entry asked for
    /// hides in a line the reader cannot read.
    #[error("{module}: the image's account databases do not read; correct or remove the line")]
    Accounts {
        /// Which module.
        module: ModuleId,
        /// The file, its line that is no entry, and why.
        #[source]
        source: Box<atomos_accounts::tables::Unread>,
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

    /// A value of the configuration this module refuses: named by its
    /// path in the configuration and the line it was written on, so that
    /// `validate` and the language server show the line (the pluginboundary
    /// study, section 6).
    #[error("{module}: {value}")]
    Refused {
        /// Which module.
        module: ModuleId,
        /// The value, where it was written, and why it is refused: boxed,
        /// as the side that succeeds pays nothing for it.
        value: Box<RefusedValue>,
    },

    /// A fact the lock holds is not in it: a download's pin, or a
    /// package's identity the resolution gives (decision 0275 point 7).
    #[error("{module}: {fact} is not in the lock: needs `atomos lock`")]
    Unlocked {
        /// Which module.
        module: ModuleId,
        /// What it asked for, and where the configuration asks for it.
        fact: Box<Asked>,
    },

    /// A module asked for another module's block of the configuration: a
    /// module reads its own alone (D-20261223-0652-5).
    #[error("{module}: asks for the block of {owner}; a module reads its own block alone")]
    Foreign {
        /// Which module asked.
        module: ModuleId,
        /// Whose block it asked for.
        owner: ModuleId,
    },

    /// A module declared in a base module's frame by a framing the
    /// registry does not hold: only a base module frames what it declares
    /// for its caller, by its own ([`crate::declare::Framing`]).
    #[error(
        "{module}: declares in the frame of {framing} by a framing the registry does not hold; \
         only a base module frames, by its own"
    )]
    Unframed {
        /// The module declaring.
        module: ModuleId,
        /// The module whose frame it named.
        framing: ModuleId,
    },

    /// A module declared a resource of a kind a base module owns outside
    /// that base module's frame: only the base module declares its kind,
    /// through the constructors another module calls
    /// ([`crate::declare::Framing::owning`]).
    #[error(
        "{module}: declares a resource of the kind {kind}, which {owner} alone declares; ask \
         {owner}'s constructors for it"
    )]
    Owned {
        /// The module declaring.
        module: ModuleId,
        /// The kind, by its word.
        kind: &'static str,
        /// The base module that owns it.
        owner: ModuleId,
    },

    /// A module's legacy part declared in the frame of a base module that
    /// owns no account: what a legacy part declares is an account or a
    /// group alone ([`crate::declare::Accounts`]).
    #[error(
        "{module}: its legacy part declares in the frame of {framing}, which makes no account; \
         a legacy part declares accounts and groups alone"
    )]
    Unaccounted {
        /// The module declaring.
        module: ModuleId,
        /// The base module whose frame it opened.
        framing: ModuleId,
    },

    /// A contribution to an aggregate no resource of the machine owns
    /// (decision 0275 point 4): it would be realised into no file.
    #[error(
        "{module}: declares {resource}, a contribution to the {aggregate}, which no resource of \
         the machine owns"
    )]
    Unowned {
        /// The module whose action realises it.
        module: ModuleId,
        /// The resource, canonically.
        resource: String,
        /// The aggregate, by its word.
        aggregate: String,
    },

    /// A machine's module the registry it is composed with does not hold.
    #[error("{module}: is not a module of the registry the machine is composed with")]
    Unregistered {
        /// The module.
        module: ModuleId,
    },

    /// Two different claims stated under one id: an id names one claim,
    /// which a report names and a skip skips.
    #[error("two different claims are stated as {id}: an id names one claim")]
    Ambiguous {
        /// The id.
        id: String,
    },

    /// A module used another it does not need on its machine: one module
    /// uses another only by a need it declares ([`Module::same_machine`]).
    #[error("{module}: uses {used}, which it does not declare it needs on its machine")]
    Unneeded {
        /// Which module.
        module: ModuleId,
        /// The module it used.
        used: ModuleId,
    },

    /// A recipe the build asked for that its cache's store does not hold,
    /// where that store serves and never keeps -- an acceptance test's,
    /// which only the effect stage's recipes job keeps: never built there,
    /// so that a recipe the job missed fails the test that asked at once.
    #[error(
        "the recipe {what} ({key}) is not in the store of recipes, and this cache's recipes \
         are served only: no build here makes one -- build it first where the store keeps, \
         as `atomos build --recipes-only` does"
    )]
    Unserved {
        /// What it makes, in a person's words.
        what: String,
        /// Its key, in hexadecimal.
        key: String,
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

    /// The refusal of a value `module` names, `what`, by the resource
    /// vocabulary's types: of a module's own constant -- a mode, an owner,
    /// a path, its name as a frame -- which each type takes as the module
    /// writes it, so that a value the vocabulary has grown to refuse names
    /// the module that wrote it. The vocabulary's refusal says no text
    /// (C-SECRET-1): `what` names the value where it is a name, which holds
    /// no secret -- a kernel parameter's key, a kernel module's name --,
    /// and its role alone where it may hold one.
    pub fn vocabulary<Refusal: fmt::Display>(
        module: ModuleId,
        what: impl fmt::Display,
    ) -> impl FnOnce(Refusal) -> Self {
        move |refusal| Self::Unsupported {
            module,
            problem: format!("{what} is refused by the resource vocabulary: {refusal}"),
        }
    }
}

/// A value of the configuration a module refuses ([`Error::Refused`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedValue {
    /// Its path in the configuration, `services.web.port`.
    pub path: String,
    /// Where it was written, where it was written at all.
    pub at: Option<Location>,
    /// What the module cannot serve, and what to do instead.
    pub problem: String,
}

impl fmt::Display for RefusedValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "`{}`{}: {}",
            self.path,
            written_at(self.at),
            self.problem
        )
    }
}

/// A fact a module asked for ([`Error::Unlocked`]): what, and where the
/// configuration asks for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// What it asked for, in words: `the download geo`.
    pub what: String,
    /// Where the configuration asks for it, where it is written at all.
    pub at: Option<Location>,
}

impl fmt::Display for Asked {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}{}", self.what, written_at(self.at))
    }
}

/// Where a value was written, as the part of a message that says so.
fn written_at(at: Option<Location>) -> String {
    at.map_or_else(String::new, |at| {
        format!(" at line {}, column {}", at.line, at.column)
    })
}

/// One piece of the standard library.
pub trait Module: Sync {
    /// The module's identity: its own constant, `ID`.
    fn id(&self) -> ModuleId;

    /// Whether this module's steps sign what they install with the
    /// operator's Secure Boot db key ([`crate::facility::Facility::sign_module`]).
    ///
    /// The result of such a step is kept under the key's certificate as
    /// well as under its own key, so that a step signed with one key is not
    /// served to a build with another.
    fn signs_kernel_modules(&self) -> bool {
        false
    }

    /// Whether `step`, one of this module's, builds from source in the
    /// build facility ([`crate::facility::Facility`], decision 0056): every
    /// step of a module that signs a kernel module it built, and one that
    /// compiles a program of its own -- the XDP program's (decision 0086) --
    /// or asks for a recipe's result, as the kernel's step does where it
    /// lays firmware. A build gives the facility only where a step of its
    /// plan asks for it, and a build of the recipes alone runs its plan
    /// through the last such step.
    fn builds_from_source(&self, step: &Step) -> bool {
        let _ = step;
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
    /// module: the image's preset enables what a module runs and disables
    /// the rest, whatever a package's script enabled. What this says is
    /// which module runs a unit -- so that a build that leaves a unit
    /// disabled names the module that runs it, and says nothing where a
    /// module of the build decided.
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
    /// A pure function of the configuration, as [`Legacy::steps`] is: the
    /// command line reads the programs it runs before anything is built,
    /// and the engine lays exactly these ([`crate::registry::Registry::runs`]).
    fn runs(&self, _config: &Config, _program: &atomos_programs::Program) -> bool {
        false
    }

    /// Every container image of atomos's own this module packs for some
    /// configuration ([`Packs`]): what a release puts beside the command
    /// line for it is each one's program too. Nothing, for most modules.
    fn images(&self) -> &'static [Packs] {
        &[]
    }

    /// Whether this module packs `image`, one of its [`Module::images`],
    /// for `config`: a pure function of the configuration, as
    /// [`Module::runs`] is, so that the programs a build is handed are
    /// known before anything is built ([`crate::registry::Registry::images`]).
    fn packs(&self, _config: &Config, _image: &Packs) -> bool {
        false
    }

    /// The state this module keeps, and how it moves from one generation
    /// to the next ([`crate::migration`], roadmap M16.1): the components it
    /// owns, their migrations, and the applications it wraps.
    ///
    /// Nothing for almost every module. Like [`Legacy::steps`] it declares
    /// and runs nothing: the planner composes every module's declarations
    /// into a plan, and the registry refuses those that do not hold
    /// together ([`crate::migration::check`]).
    fn migrations(&self) -> Migrations {
        Migrations::new()
    }

    /// What the configuration asks of this module, declared as resources
    /// into `out` ([`crate::declare`], decision 0275 points 3 and 4).
    ///
    /// A pure function of `input`, the one way a module sees anything: its
    /// own block, the modules it needs, why it is on its machine, and the
    /// facts the engine recorded before planning -- each read recorded, so
    /// that its digest reaches the key. No filesystem, clock, program or
    /// network. Declaring nothing is the answer of a module that plans
    /// legacy steps alone, and of one whose area the configuration does not
    /// mention.
    ///
    /// # Errors
    ///
    /// [`Error`] for a configuration this module cannot serve, naming the
    /// value's path ([`Input::refused`]).
    fn declare(&self, _input: &Input<'_>, _out: &mut Declarations) -> Result<(), Error> {
        Ok(())
    }

    /// The legacy steps this module plans and does, where it has not
    /// declared all of its work as resources yet ([`Module::declare`]):
    /// itself, for a module that implements [`Legacy`], and none for one
    /// that declares.
    ///
    /// A module that plans legacy steps answers `Some(self)`; the modules
    /// that do are the debts of `ci/legacy-modules.tsv`, which only shrinks,
    /// and a module that implements [`Legacy`] without answering here is
    /// one the ratchet finds missing from what it measures.
    fn legacy(&self) -> Option<&dyn Legacy> {
        None
    }
}

/// One asking of a configuration's modules within a command: the
/// configuration with its claims, derived once for every reader of them
/// ([`Claimed`]), and the proofs of the firewall's ruleset the command has
/// made, each kept for its whole key ([`Kept`]; the coordinator's ruling
/// D-20261230-0330). What the engine hands every module it asks
/// ([`Legacy::steps_asked`]) -- one value of the command's, never a static;
/// a module that reads none of it keeps its [`Legacy::steps`] of the
/// configuration alone, which the default asks.
#[derive(Debug, Clone, Copy)]
pub struct Asking<'c> {
    /// The configuration, with its claims.
    claimed: &'c Claimed,
    /// The proofs the command has made.
    proofs: &'c Kept,
}

impl<'c> Asking<'c> {
    /// `claimed` asked, with the proofs its command made, `proofs`.
    #[must_use]
    pub const fn new(claimed: &'c Claimed, proofs: &'c Kept) -> Self {
        Self { claimed, proofs }
    }

    /// The configuration, with its claims.
    #[must_use]
    pub const fn claimed(&self) -> &'c Claimed {
        self.claimed
    }

    /// The proofs the command has made.
    #[must_use]
    pub const fn proofs(&self) -> &'c Kept {
        self.proofs
    }
}

/// The older two questions a module answers until it declares its work
/// ([`Module::declare`]): **before anything is built**, which steps the
/// configuration asks of it, and **then**, for each step the cache does not
/// hold, to do that one thing.
///
/// Both or neither: a module that plans steps does them, so the two are one
/// trait, implemented whole, and a module that plans none has nothing to
/// run. Its steps are one action kind of the one plan, with the footprint
/// the module writes by hand and today's chained key; the trait goes when
/// no module implements it (roadmap M3.218).
///
/// A module that plans and does:
///
/// ```
/// use atomos_config::schema::Config;
/// use atomos_modulekit::build::Build;
/// use atomos_modulekit::material::Generated;
/// use atomos_modulekit::module::{Error, Legacy};
/// use atomos_modulekit::step::Step;
///
/// struct Whole;
///
/// impl Legacy for Whole {
///     fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
///         Ok(Vec::new())
///     }
///     fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), Error> {
///         Ok(())
///     }
/// }
/// ```
///
/// ... and one that plans without doing, which the compiler refuses -- the
/// same text, `run` left out:
///
/// ```compile_fail
/// use atomos_config::schema::Config;
/// use atomos_modulekit::build::Build;
/// use atomos_modulekit::material::Generated;
/// use atomos_modulekit::module::{Error, Legacy};
/// use atomos_modulekit::step::Step;
///
/// struct Half;
///
/// impl Legacy for Half {
///     fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
///         Ok(Vec::new())
///     }
/// }
/// # fn unused(_: &mut Build<'_>) {}
/// ```
pub trait Legacy: Sync {
    /// The legacy steps this configuration asks of this module, asked as the
    /// engine asks within one command ([`Asking`]): by default its
    /// [`Legacy::steps`] of the configuration, for a module that reads
    /// nothing the command keeps. The firewall reads the configuration's
    /// claims of who reaches what from their one derivation, and keeps its
    /// proof for the command.
    ///
    /// # Errors
    ///
    /// As [`Legacy::steps`].
    fn steps_asked(&self, asking: &Asking<'_>, generated: &Generated) -> Result<Vec<Step>, Error> {
        self.steps(asking.claimed(), generated)
    }

    /// The legacy steps this configuration asks of this module.
    ///
    /// A pure function: no filesystem, no clock, no network. The plan has to
    /// be derivable and comparable without building anything, and a step whose
    /// inputs depend on the machine would cache against the wrong key.
    ///
    /// Returning nothing is the normal answer for a configuration that does
    /// not mention this module's area.
    ///
    /// The second argument is what the build generated and a configuration
    /// cannot contain -- the public half of a key pair, a certificate
    /// ([`crate::material`]). Almost every module ignores it. A module that
    /// uses it puts what it took **into the step**, because that is what makes
    /// the material part of the cache key: a step that looked identical for two
    /// different keys would be served the previous one's result (§13).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a configuration this module cannot serve.
    fn steps(&self, config: &Config, generated: &Generated) -> Result<Vec<Step>, Error>;

    /// The accounts and groups the legacy steps' work needs, declared from
    /// the whole configuration, as the steps read it (roadmap M3.207): each
    /// through the account module's constructors, under the condition the
    /// step that needs it is planned on -- one function asked by both --,
    /// realised by the accounts' composer like every other module's.
    ///
    /// The one way a legacy part declares, and it declares accounts and
    /// groups alone: its door, [`Accounts`], has no other. A road, not a
    /// second way: when the module declares its work whole
    /// ([`Module::declare`], from its own block and the handles of the
    /// modules it needs), this goes with the trait (roadmap M3.218).
    ///
    /// Nothing, for a legacy part whose steps need no account.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a configuration this module cannot
    /// serve; the account module's constructors' own.
    fn declare(&self, _config: &Config, _out: &mut Accounts<'_, '_>) -> Result<(), Error> {
        Ok(())
    }

    /// Do one legacy step.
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
        #![proptest_config(atomos_testkit::properties::configuration())]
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

    /// A module that names the machine it is asked of, in its one step.
    struct Naming;

    impl super::Legacy for Naming {
        fn steps(
            &self,
            config: &atomos_config::schema::Config,
            _: &crate::material::Generated,
        ) -> Result<Vec<crate::step::Step>, Error> {
            Ok(vec![crate::step::Step::new(
                ModuleId::new("naming"),
                config.name.value.to_string(),
                crate::limit::Limit::minutes(1),
            )])
        }

        fn run(&self, _: &crate::step::Step, _: &mut crate::build::Build<'_>) -> Result<(), Error> {
            Ok(())
        }
    }

    /// Verifies: REQ-BUILD-774. Technique: partition -- a module that
    /// reads nothing the command keeps, asked through an asking. Oracle:
    /// specification -- the asking hands the module the configuration it
    /// was made of and the command's store, and a module that keeps
    /// nothing answers it as it answers the configuration alone.
    #[test]
    fn an_asking_answers_a_module_as_its_configuration_alone_does() {
        use super::Legacy as _;
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
        let claimed = atomos_config::expectations::Claimed::new(config.clone());
        let proofs = crate::proofs::Kept::new();
        let asking = super::Asking::new(&claimed, &proofs);
        assert!(std::ptr::eq(asking.claimed(), std::ptr::from_ref(&claimed)));
        assert!(std::ptr::eq(asking.proofs(), std::ptr::from_ref(&proofs)));
        let generated = crate::material::Generated::unknown();
        assert_eq!(
            Naming.steps_asked(&asking, &generated).expect("its steps"),
            Naming.steps(&config, &generated).expect("its steps")
        );
        assert_eq!(
            proofs.made(),
            0,
            "a module that keeps nothing proves nothing"
        );
        // And it does what it planned, as every module does.
        let step = Naming
            .steps_asked(&asking, &generated)
            .expect("its steps")
            .remove(0);
        let (mut image, sources) = (
            crate::rootfs::Rootfs::new(),
            crate::sources::Sources::new("."),
        );
        let written = crate::written::Written::default();
        let mut build = crate::build::Build {
            image: &mut image,
            sources: &sources,
            sandbox: &crate::sandbox::Refusing,
            written: &written,
        };
        Naming.run(&step, &mut build).expect("it runs");
    }
}
