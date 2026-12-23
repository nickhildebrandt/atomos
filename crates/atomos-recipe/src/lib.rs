// SPDX-License-Identifier: Apache-2.0

//! A recipe of the base line: how atomos builds one upstream release into
//! what its images ship, now that atomos builds its base from the projects'
//! own releases rather than taking Debian's (decision 0300; roadmap M24.2).
//!
//! A recipe is a file of atomos's configuration language (decision 0282:
//! general words, closed shapes), one per release, beside the keys and tag
//! objects it names, in this crate's `data/` -- the base line's
//! definition. It says:
//!
//! - **the release** -- `name`, upstream's `version`, and the `tag` every
//!   citation is read at;
//! - **its `licence`**, an SPDX expression read from the release's own
//!   files, with where; an output whose licence differs says its own;
//! - **its `source`** ([`source`]): the file, pinned by SHA-256 and size,
//!   and how its project authenticates it -- a detached signature, a signed
//!   list of checksums, a signed tag, or atomos's own checksum where the
//!   project publishes none, said so; the engine's
//!   `atomos_engine::release::verify` is the one check of a fetched one;
//! - **its `watch`** ([`watch`]): where new releases are seen, and the
//!   cadence class the intake (M24.9) decides by;
//! - **its `build`** ([`system`]): the build system's kind, the kind the
//!   key, with its switches, each a typed value with where the release's own
//!   build file says it (`file:line@tag`);
//! - **its `profile`** changes ([`profile`]): departures from the one build
//!   profile, each with its measurement, and the upstream's constraints,
//!   each with its citation -- nothing else changes how it is compiled;
//! - **its `check`**: the release's own tests, or none with the reason;
//! - **its `outputs`** ([`outputs`]): every file, link and directory it
//!   installs, with modes and owners.
//!
//! What a recipe does not say is the line's ([`Line`]): the processor's
//! level, which is one value for all of atomos
//! ([`atomos_hardware::level::BASELINE`], decision 0301), the
//! build profile ([`profile::PROFILE`]), and where things go in the image
//! ([`Layout`]). So changing the level is one line of code, and every
//! recipe's key changes with it ([`Recipe::key`]).
//!
//! What a recipe builds with -- its environment -- is no Debian index: it
//! is the line's toolchain recipe (M24.5) and the recipes it builds
//! against, whose keys go into its own ([`Inputs::environment`]). And
//! [`plan`] says, before anything runs, every command the build runs and
//! every variable it sees: what a golden file holds and a reviewer reads.
//!
//! ```
//! use atomos_recipe::line::{self, BASE};
//! use atomos_recipe::{Inputs, plan::plan};
//!
//! # fn main() -> Result<(), atomos_recipe::Refused> {
//! for recipe in line::recipes()? {
//!     // Every command and variable of its build, before anything runs.
//!     let planned = plan(&recipe, &BASE);
//!     // The key its result is kept under: its toolchain's key and the
//!     // engine's epoch beside what the recipe and the line say.
//!     let inputs = Inputs { environment: &[0; 32], epoch: b"epoch" };
//!     let key = recipe.key(&BASE, inputs);
//!     assert_eq!(key, recipe.key(&BASE, inputs));
//!     assert!(!planned.steps.is_empty());
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## Why it is a crate of its own
//!
//! A recipe is a format of its own, and the crate that owns a format reads
//! it (§5a: the configuration crate reads the operator's file, the settings
//! crate its own, this one the base line's recipes). It knows nothing of
//! builds: the engine's build facility runs a plan, and its
//! `atomos_engine::release` holds a fetched release to the recipe's source,
//! on the engine's own OpenPGP reader (decision 0024) -- one verifier,
//! which this crate's types describe and do not run.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod line;
pub mod outputs;
pub mod plan;
pub mod profile;
pub mod source;
pub mod system;
pub mod toolchain;
pub mod value;
pub mod watch;

use atomos_hardware::level::Level;
use serde::Deserialize;

use self::outputs::{Kind, Outputs};
use self::profile::{BuildProfile, Changes, Language};
use self::source::Source;
use self::system::{Build, Check};
use self::value::{Citations, Licence, Name, Word};
use self::watch::Watch;

/// One recipe of the base line.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawRecipe")]
pub struct Recipe {
    /// Its name, which its file is named by.
    pub name: Name,
    /// Upstream's version.
    pub version: Word,
    /// The release's tag, which every citation is read at.
    pub tag: Word,
    /// The release's licence, and where its files say it.
    pub licence: Licensed,
    /// The release's file and how it is authenticated.
    pub source: Source,
    /// Where new releases are seen.
    pub watch: Watch,
    /// How it builds.
    pub build: Build,
    /// What it changes of the line's build profile.
    pub profile: Changes,
    /// How the release's own tests run.
    pub check: Check,
    /// What it installs.
    pub outputs: Outputs,
    /// Why nothing it builds is delivered, where that is so: built only as
    /// a stage of what needs it, its outputs declared by no plan, so that
    /// no image takes them.
    pub held: Option<String>,
}

/// A licence, and where the release's own files say it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Licensed {
    /// The SPDX expression.
    pub expression: Licence,
    /// Where the release's files say it.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecipe {
    name: Name,
    version: Word,
    tag: Word,
    licence: Licensed,
    source: Source,
    watch: Watch,
    build: Build,
    #[serde(default)]
    profile: Changes,
    check: Check,
    outputs: Outputs,
    #[serde(default)]
    held: Option<String>,
}

/// Why a recipe as written contradicts itself.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Contradiction {
    /// A recipe of the kernel's own build -- the kernel, its headers -- that
    /// changes the profile, which reaches nothing of it.
    #[error(
        "the kernel is built by its own configuration and Makefile: a departure or a \
         constraint of the profile reaches no compile line of it"
    )]
    KernelProfile,
    /// A change of the profile that does not fit it.
    #[error(transparent)]
    Profile(#[from] profile::Unfit),
    /// A directory of a cargo build, which installs nothing itself.
    #[error(
        "{0}: cargo installs nothing itself, so no directory of its build is installed whole: \
         each file is declared with where the build leaves it"
    )]
    CargoDirectory(String),
    /// A file's `from` outside a cargo build, or missing in one.
    #[error(
        "{0}: a file says where the build leaves it (from) where cargo builds, which installs \
         nothing itself -- and only there"
    )]
    MisplacedFrom(String),
    /// No output at all.
    #[error("a recipe makes something: its runtime and its development outputs are both empty")]
    NothingMade,
}

impl TryFrom<RawRecipe> for Recipe {
    type Error = Contradiction;

    fn try_from(raw: RawRecipe) -> Result<Self, Contradiction> {
        let language = raw.build.language();
        if raw.build.kernel_s_own()
            && !(raw.profile.departures.is_empty() && raw.profile.constraints.is_empty())
        {
            return Err(Contradiction::KernelProfile);
        }
        raw.profile.fit(language, &line::BASE.profile)?;
        let cargo = matches!(raw.build, Build::Cargo(_));
        for output in raw.outputs.all() {
            if cargo && matches!(output.kind, Kind::Directory) {
                return Err(Contradiction::CargoDirectory(output.path.to_string()));
            }
            if let Kind::File { from, .. } = &output.kind
                && from.is_some() != cargo
            {
                return Err(Contradiction::MisplacedFrom(output.path.to_string()));
            }
        }
        if raw.outputs.all().next().is_none() {
            return Err(Contradiction::NothingMade);
        }
        Ok(Self {
            name: raw.name,
            version: raw.version,
            tag: raw.tag,
            licence: raw.licence,
            source: raw.source,
            watch: raw.watch,
            build: raw.build,
            profile: raw.profile,
            check: raw.check,
            outputs: raw.outputs,
            held: raw.held,
        })
    }
}

/// Why a recipe is refused: where, and what it is not.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// Its text is not a recipe.
    #[error("{name}: the recipe is refused")]
    Read {
        /// The recipe's file.
        name: String,
        /// What the reader says, at its line and column.
        #[source]
        cause: Box<atomos_yaml::Error>,
    },
    /// It names itself otherwise than its file is named.
    #[error("{name}: the recipe names itself {said}, and its file is {name}.yaml")]
    Misnamed {
        /// The recipe's file.
        name: String,
        /// The name it says.
        said: String,
    },
    /// The toolchain names what the line's recipes cannot build.
    #[error("toolchain: the toolchain is refused")]
    Toolchain(#[source] toolchain::Unplanned),
}

/// The recipe `text`, from the file named `name`.
///
/// # Errors
///
/// [`Refused`], at the line and column of what is not a recipe.
pub fn read(name: &str, text: &str) -> Result<Recipe, Refused> {
    atomos_yaml::read(text).map_err(|cause| Refused::Read {
        name: name.to_owned(),
        cause: Box::new(cause),
    })
}

/// Where a recipe installs into: one layout for the whole line, as every
/// build system's own switches name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// The prefix: `/usr` (merged `/usr`).
    pub prefix: &'static str,
    /// The libraries: one directory, no multilib and no 32-bit (the owner,
    /// 2026-12-23 02:29).
    pub libraries: &'static str,
    /// The system's configuration.
    pub configuration: &'static str,
    /// The variable state.
    pub state: &'static str,
    /// The runtime state.
    pub runtime: &'static str,
}

/// The base line: what every recipe of it is built with besides itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line {
    /// The processor's level every recipe is compiled for.
    pub baseline: Level,
    /// The build profile.
    pub profile: BuildProfile,
    /// Where it installs into.
    pub layout: Layout,
}

/// What a recipe's key is made of besides the recipe and its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inputs<'a> {
    /// The key of its environment: the toolchain recipe's and those of the
    /// recipes it builds against, folded by the action graph that builds
    /// them first.
    pub environment: &'a [u8; 32],
    /// The epoch of the engine's code that runs a recipe (decision 0056:
    /// "the engine's code that ran it").
    pub epoch: &'a [u8],
}

/// One framed SHA-256: the domain, then every field, each prefixed by its
/// length -- so that no field's bytes can pass for another's. The framing
/// is engineepoch's `atomos_cryptography::digest::framed`, which this
/// becomes once that block lands (named in this block's report).
pub(crate) struct Framed(atomos_cryptography::digest::Sha256);

impl Framed {
    /// A hash framed in `domain`, which is its first field.
    pub(crate) fn new(domain: &str) -> Self {
        let mut framed = Self(atomos_cryptography::digest::Sha256::new());
        framed.field(domain.as_bytes());
        framed
    }

    /// `bytes` as the next field, after its length.
    pub(crate) fn field(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(&(bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
        self
    }

    /// The hash of every field so far.
    pub(crate) fn finish(self) -> [u8; 32] {
        self.0.finish()
    }
}

impl Recipe {
    /// The language whose half of the profile it builds with.
    #[must_use]
    pub fn language(&self) -> Language {
        self.build.language()
    }

    /// The key its result is kept under: everything that makes its bytes
    /// -- the source, every crate's and every release's beside it pin, the plan's every command and
    /// variable (its switches, the line's baseline, profile and layout, its
    /// departures and constraints) and every output it declares, each with
    /// its line, an output's own licence among it -- its environment's key
    /// and the engine's epoch -- and nothing that does not: not its
    /// citations, its watch, the release's licence or how its source was
    /// authenticated, so that none of them rebuilds anything.
    #[must_use]
    pub fn key(&self, line: &Line, inputs: Inputs<'_>) -> [u8; 32] {
        self.keyed(line, inputs, &plan::plan(self, line))
    }

    /// Every licence of what it builds from: its release's, then each of
    /// the releases unpacked beside it -- what a bill of materials names.
    pub fn licences(&self) -> impl Iterator<Item = &Licensed> {
        std::iter::once(&self.licence)
            .chain(self.build.beside().iter().map(|beside| &beside.licence))
    }

    /// Its key where `planned` builds it: a pass of the toolchain's, whose
    /// plan is the pass's, never an image's.
    pub(crate) fn keyed(&self, line: &Line, inputs: Inputs<'_>, planned: &plan::Plan) -> [u8; 32] {
        let mut framed = Framed::new("atomos recipe");
        framed
            .field(self.name.as_str().as_bytes())
            .field(self.source.sha256.bytes())
            .field(&self.source.size.to_le_bytes());
        if let Build::Cargo(cargo) = &self.build {
            for pinned in &cargo.crates {
                framed.field(pinned.sha256.bytes());
            }
        }
        for beside in self.build.beside() {
            framed
                .field(beside.source.sha256.bytes())
                .field(&beside.source.size.to_le_bytes());
        }
        framed.field(planned.to_string().as_bytes());
        framed.field(line.baseline.word().as_bytes());
        framed.field(line.profile.canonical().as_bytes());
        framed.field(inputs.environment).field(inputs.epoch);
        framed.finish()
    }
}
