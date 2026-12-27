// SPDX-License-Identifier: Apache-2.0

//! A recipe of the base line: how atomos builds one upstream release into
//! what its images ship, now that atomos builds its base from the projects'
//! own releases rather than taking Debian's (decision 0300; roadmap M24.2).
//!
//! A recipe is a file of atomos's configuration language (decision 0282:
//! general words, closed shapes), one per release, beside the keys and tag
//! objects it names, in `atomos-base-line`'s `data/` -- the base line's
//! definition, a crate of its own, which this one, the format, does not
//! hold. It says:
//!
//! - **the release** -- `name`, the upstream `project` whose release it is,
//!   upstream's `version`, the `tag` every
//!   citation is read at, and the moment it was `released`: when its
//!   project signed it, which the one verifier holds to the project's
//!   signature, and which every program of its build is given as
//!   `SOURCE_DATE_EPOCH` (Q-277 as amended by decision 0300);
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
//!   build file says it (`file:line@tag`) and why it is set ([`reason`]);
//! - **its `profile`** ([`profile`]): its tuning row -- why its project's
//!   release configuration stands as it is, or its departures from it, each
//!   with its measurement (M24.55) -- the flags of that release where its
//!   build system has no option for them, with where, and the upstream's
//!   constraints, each with its citation -- nothing else changes how it is
//!   compiled;
//! - **its `outputs`** ([`outputs`]): every file, link and directory it
//!   installs, with modes and owners.
//!
//! Beside what it installs, a recipe's build has one more output, which no
//! recipe declares since its kind says it: its **effective switches**
//! ([`effective`]): what the build system's own record says it took, read,
//! held to every switch the recipe asks -- the build fails where one
//! differs -- and kept in [`plan::SWITCHES`], never shipped. A `configure`
//! that refuses no unknown option is held before it runs to taking every
//! switch asked, read from its own text ([`options`]).
//!
//! - **its `inputs`** ([`input`]): the other recipes of the line its build
//!   is built from, each `link` or `run`, with where the release's own
//!   build asks for it; none where it builds from its release and its
//!   environment alone.
//!
//! What a recipe does not say is the line's ([`Line`]): the processor's
//! level, which is one value for all of atomos
//! ([`atomos_hardware::level::BASELINE`], decision 0301), the
//! build profile ([`profile::PROFILE`]), and where things go in the image
//! ([`Layout`]). So changing the level is one line of code, and every
//! recipe's key changes with it ([`Recipe::keyed`]).
//!
//! Beside its recipes, a line keeps **the recipe list** ([`list`], its
//! form; `atomos-base-line` holds the line's): every foreign source whose
//! libraries atomos's programs link, or whose development files the build
//! hosts hold, with what becomes of it -- a recipe of the line, a recipe a
//! roadmap row plans, atomos's own in its place, taken finished, or kept
//! on the hosts -- so that no library a program needs is missed by the
//! base (roadmap M24.8).
//!
//! What a recipe builds with is no Debian index: the line's build
//! environment and compilers, and the artefacts of the other recipes it
//! declares as its **inputs** ([`input`]), each `link` or `run`. And
//! [`plan`] says, before anything runs, every command the build runs and
//! every variable it sees: what a golden file holds and a reviewer reads.
//! A recipe's **key** ([`key`]) is made of exactly what its build reads --
//! its release, its plan, its line, the code that carries the plan out,
//! its environment, its compilers, and of each input its interface or all
//! of it ([`artefact`]) -- and the places its build is laid with are worked
//! out from the same value, so that what is laid is what the key holds.
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! use atomos_hardware::level::BASELINE;
//! use atomos_recipe::key::{Compilers, Environment, Given, Issued, ModuleCertificate};
//! use atomos_recipe::plan::plan;
//! use atomos_recipe::profile::PROFILE;
//! use atomos_recipe::{Layout, Line};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // A line: the one baseline, the one build profile, and a layout.
//! let line = Line {
//!     baseline: BASELINE,
//!     profile: PROFILE,
//!     layout: Layout {
//!         prefix: "/usr",
//!         libraries: "/usr/lib",
//!         configuration: "/etc",
//!         state: "/var",
//!         runtime: "/run",
//!     },
//! };
//! // A recipe, read from its file's text: the kernel's headers.
//! let recipe = atomos_recipe::read(
//!     "linux-headers",
//!     r#"
//! name: linux-headers
//! project: linux
//! version: 7.3.10
//! tag: v7.3.10
//! released: 2026-12-19T12:52:41Z
//! licence:
//!   expression: GPL-2.0-only WITH Linux-syscall-note
//!   verified_in: [COPYING:3]
//! source:
//!   url: https://www.kernel.org/pub/linux/kernel/v7.x/linux-7.3.10.tar.xz
//!   sha256: 42d0e97a7573f377b98f372b69a71c4e7551c9694937917134f076d4961030a1
//!   size: 162733828
//!   signature:
//!     url: https://www.kernel.org/pub/linux/kernel/v7.x/linux-7.3.10.tar.sign
//!     over: decompressed
//!     key:
//!       file: linux.asc
//!       sha256: 74011aacc95cce68bf221c6f5a2d9fed0d8e370a985816ea423eafeccc26f781
//! watch:
//!   kernel: longterm
//!   fixes_in: point
//!   limited_by: openzfs
//! build:
//!   headers: {}
//! profile:
//!   kept: "nothing of it is compiled: the kernel's headers, installed"
//! outputs:
//!   runtime: []
//!   development:
//!     - directory: /usr/include/linux
//! "#,
//! )?;
//! let environment = Environment { output: [1; 32], description: [2; 32] };
//! let compilers = Compilers { clang: [3; 32], gcc: [4; 32], rust: [5; 32] };
//! // A kernel trusts the certificate its modules are signed for: the
//! // release's, issued by its signer; here a test's.
//! let certificate = ModuleCertificate { issued: Issued::Test, sha256: [6; 32] };
//! let given = Given {
//!     protocol: &[0; 32],
//!     environment: &environment,
//!     compilers: &compilers,
//!     inputs: &BTreeMap::new(),
//!     module_certificate: Some(&certificate),
//! };
//! // Every command and variable of its build, before anything runs.
//! let planned = plan(&recipe, &line);
//! // The key its result is kept under, of what its build reads.
//! let keyed = recipe.keyed(&line, &given)?;
//! assert_eq!(keyed, recipe.keyed(&line, &given)?);
//! assert!(!planned.steps.is_empty());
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
//! which this crate's types describe and do not run. And it holds no recipe
//! of the line: those are `atomos-base-line`'s, which the code that carries
//! a plan out does not link, so that a recipe added or changed moves no
//! other recipe's key (roadmap M24.4).

#![forbid(unsafe_code)]

pub mod artefact;
pub mod checks;
pub mod compiler;
pub mod components;
pub mod effective;
pub mod finished;
pub mod input;
pub mod key;
pub mod linked;
pub mod list;
pub mod options;
pub mod outputs;
pub mod plan;
pub mod profile;
pub mod proof;
pub mod reason;
pub mod source;
pub mod symbols;
pub mod system;
pub mod toolchain;
pub mod value;
pub mod watch;

use atomos_hardware::level::{BASELINE, Level};
use serde::Deserialize;

use self::compiler::Compiler;
use self::input::Inputs;
use self::key::{Given, Keyed, Unkeyed};
use self::outputs::{Kind, Outputs};
use self::profile::{BuildProfile, Changes, Language};
use self::source::Source;
use self::system::{Build, Directory};
use self::value::{Citations, Licence, Moment, Name, Version, Word};
use self::watch::Watch;

/// One recipe of the base line.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawRecipe")]
pub struct Recipe {
    /// Its name, which its file is named by.
    pub name: Name,
    /// The upstream project whose release it builds, by the name the
    /// release is named by (`util-linux` for `util-linux-libraries`): the
    /// owner of every feature its libraries' `.note.dlopen` names, so that
    /// a recipe split from one release, or renamed, keeps meeting a need on
    /// the feature (roadmap M15.65).
    pub project: Name,
    /// Upstream's version, in the grammar a release index writes it in.
    pub version: Version,
    /// The release's tag, which every citation is read at.
    pub tag: Word,
    /// When its project signed the release: the moment of its signature,
    /// of its list of checksums or of its signed tag, to the second; where
    /// the project signs nothing, the moment it announces, cited at the
    /// source's `announced` and not verified. Every program of its build is
    /// given it as `SOURCE_DATE_EPOCH`.
    pub released: Moment,
    /// The release's licence, and where its files say it.
    pub licence: Licensed,
    /// The release's file and how it is authenticated.
    pub source: Source,
    /// Where new releases are seen.
    pub watch: Watch,
    /// How it builds.
    pub build: Build,
    /// Its C and C++ compiler: Clang, unless it says why GCC.
    pub compiler: Compiler,
    /// What it changes of the line's build profile.
    pub profile: Changes,
    /// The other recipes of the line it is built from.
    pub inputs: Inputs,
    /// What it installs.
    pub outputs: Outputs,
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
    project: Name,
    version: Version,
    tag: Word,
    released: Moment,
    licence: Licensed,
    source: Source,
    watch: Watch,
    build: Build,
    #[serde(default)]
    compiler: Compiler,
    #[serde(default)]
    profile: Changes,
    #[serde(default)]
    inputs: Inputs,
    outputs: Outputs,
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
    /// A GN build's recipe that changes the profile, which reaches nothing
    /// of it: GN takes its compiler and flags from its build files.
    #[error(
        "a gn build takes its compiler and every flag from its build files and its arguments: \
         a departure or a constraint of the profile reaches no compile line of it; a measured \
         departure is a switch of its own"
    )]
    GnProfile,
    /// A change of the profile that does not fit it.
    #[error(transparent)]
    Profile(#[from] profile::Unfit),
    /// No tuning row: neither why its release stands nor a departure.
    #[error(
        "every recipe has its tuning row (M24.55): kept, with why its project's release \
         configuration stands without a departure, or its departures, each with its measurement"
    )]
    Untuned,
    /// A tuning row that says the release stands, beside a departure.
    #[error(
        "kept says the project's release configuration stands without a departure, and the \
         recipe departs from it: its departures are its tuning row"
    )]
    KeptBesideDeparture,
    /// No release flags where the build system has no option for its
    /// release.
    #[error(
        "a {0} build names the flags its project's configuration sets for its release, with \
         where: that configuration sets them only where the environment names none, and the \
         line's CFLAGS replace them"
    )]
    ReleaseFlagsUnnamed(&'static str),
    /// Release flags where the build system asks its release by its own
    /// option, builds by its own profile, or takes no flag of the profile.
    #[error(
        "a {0} build names no release flags: its build system is asked for its release by its \
         own option or profile, or is built by its own configuration"
    )]
    ReleaseFlagsNamed(&'static str),
    /// An optimisation level added where the build system's own option sets
    /// it: why the option is the one way, said for the kind.
    #[error(
        "{1}: a {0} build's optimisation is its build system's option -- {2}: depart by that \
         option, a switch whose reason is the measurement"
    )]
    LevelBesideOption(&'static str, profile::Setting, &'static str),
    /// A directory of a build that installs nothing itself -- cargo's or
    /// Go's -- which no install would lay.
    #[error(
        "{0}: cargo and go install nothing themselves, so no directory of their build is \
         installed whole: each file is declared with where the build leaves it"
    )]
    UninstalledDirectory(String),
    /// A file's `from` outside a cargo or Go build, or missing in one.
    #[error(
        "{0}: a file says where the build leaves it (from) where cargo or go builds, which \
         install nothing themselves -- and only there"
    )]
    MisplacedFrom(String),
    /// A file's `from` that leaves the release's directory.
    #[error(
        "{0}: a file is taken from within the release's directory: its from is relative and \
         climbs no higher than that directory"
    )]
    FromOutsideSource(String),
    /// No output at all.
    #[error("a recipe makes something: its runtime and its development outputs are both empty")]
    NothingMade,
    /// An input that is the recipe itself.
    #[error("{0} is its own input: a recipe is built from what was built before it")]
    OwnInput(String),
    /// A switch whose value, taken from the release, cannot be given: a
    /// part of it the recipe does not say.
    #[error(transparent)]
    Derivation(#[from] system::Unbuildable),
    /// A switch whose value names the place of an input the recipe does
    /// not declare.
    #[error(
        "{switch}: its value names {place}, the place of an input the recipe does not \
         declare: only a declared input is laid there"
    )]
    UndeclaredPlace {
        /// The switch, as spelled.
        switch: String,
        /// The place it names, `/inputs/<recipe>`.
        place: String,
    },
}

impl TryFrom<RawRecipe> for Recipe {
    type Error = Contradiction;

    fn try_from(raw: RawRecipe) -> Result<Self, Contradiction> {
        let language = raw.build.language();
        if raw.build.own_compiler()
            && !(raw.profile.departures.is_empty() && raw.profile.constraints.is_empty())
        {
            return Err(if raw.build.kernel_s_own() {
                Contradiction::KernelProfile
            } else {
                Contradiction::GnProfile
            });
        }
        raw.profile.fit(language, &profile::PROFILE)?;
        // A switch a measurement chose departs from the project's release
        // as a departure of the profile does: either is a tuning row.
        let measured = !raw.profile.departures.is_empty()
            || raw
                .build
                .switches()
                .iter()
                .any(|switch| matches!(switch.reason(), reason::Reason::Measurement(_)));
        match (raw.profile.kept.is_some(), measured) {
            (false, false) => return Err(Contradiction::Untuned),
            (true, true) => return Err(Contradiction::KeptBesideDeparture),
            _ => {}
        }
        let release = raw.build.release();
        match (
            release == profile::Release::Flags,
            raw.profile.release.is_some(),
        ) {
            (true, false) => return Err(Contradiction::ReleaseFlagsUnnamed(raw.build.kind())),
            (false, true) => return Err(Contradiction::ReleaseFlagsNamed(raw.build.kind())),
            _ => {}
        }
        // One way to depart from a build system's own level: its option.
        if let profile::Release::Option { level: why } = release
            && let Some(level) = raw
                .profile
                .departures
                .iter()
                .filter_map(|departure| departure.add.as_ref())
                .find(|setting| setting.is_level())
        {
            return Err(Contradiction::LevelBesideOption(
                raw.build.kind(),
                level.clone(),
                why,
            ));
        }
        outputs_fit(&raw.build, &raw.outputs)?;
        if raw.inputs.of(raw.name.as_str()).is_some() {
            return Err(Contradiction::OwnInput(raw.name.to_string()));
        }
        let mut build = raw.build;
        build.derive(&system::ReleaseIdentity {
            tag: &raw.tag,
            commit: raw.source.commit(),
            date: raw.source.date.as_ref(),
        })?;
        places_declared(&build, &raw.inputs)?;
        Ok(Self {
            name: raw.name,
            project: raw.project,
            version: raw.version,
            tag: raw.tag,
            released: raw.released,
            licence: raw.licence,
            source: raw.source,
            watch: raw.watch,
            build,
            compiler: raw.compiler,
            profile: raw.profile,
            inputs: raw.inputs,
            outputs: raw.outputs,
        })
    }
}

/// Whether `outputs` fit `build`: a build that installs nothing itself --
/// cargo's, Go's or GN's -- lays no directory whole and names where it leaves
/// each file, one that installs names no such place, a file's `from`
/// climbs no higher than the release's directory, and something is made.
/// Returns the first contradiction found.
fn outputs_fit(build: &Build, outputs: &Outputs) -> Result<(), Contradiction> {
    let installs_nothing = matches!(build, Build::Cargo(_) | Build::Go(_) | Build::Gn(_));
    // How deep in the release's directory a build that installs nothing
    // itself runs: so far and no farther may a file's `from` climb.
    let directory = match build {
        Build::Cargo(cargo) => Some(cargo.directory()),
        Build::Go(go) => go.directory(),
        _ => None,
    }
    .map(system::ReleasePath::as_str)
    .or(matches!(build, Build::Gn(_)).then_some(system::GN_OUT));
    let depth = directory.map_or(0, |directory| {
        directory
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .count()
    });
    for output in outputs.all() {
        if installs_nothing && matches!(output.kind, Kind::Directory) {
            return Err(Contradiction::UninstalledDirectory(output.path.to_string()));
        }
        if let Kind::File { from, .. } = &output.kind
            && from.is_some() != installs_nothing
        {
            return Err(Contradiction::MisplacedFrom(output.path.to_string()));
        }
        if let Kind::File {
            from: Some(from), ..
        } = &output.kind
            && !within(from.as_str(), depth)
        {
            return Err(Contradiction::FromOutsideSource(output.path.to_string()));
        }
    }
    if outputs.all().next().is_none() {
        return Err(Contradiction::NothingMade);
    }
    Ok(())
}

/// Whether the relative path `from`, taken in a directory `depth` levels
/// below the release's, stays within the release's directory.
fn within(from: &str, depth: usize) -> bool {
    if from.starts_with('/') {
        return false;
    }
    let mut level = depth;
    for part in from.split('/') {
        match part {
            "" | "." => {}
            ".." => match level.checked_sub(1) {
                Some(up) => level = up,
                None => return false,
            },
            _ => level += 1,
        }
    }
    true
}

/// Why a recipe is refused: where, and what it is not.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// Its text is not a recipe, or not a finished release.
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
    /// A recipe whose build names a component list it is not read with.
    #[error("{name}: its build names the component list {list}, which it is not read with")]
    Unlisted {
        /// The recipe's file.
        name: String,
        /// The list.
        list: String,
    },
    /// A component list of the line that is no list.
    #[error(transparent)]
    ComponentList(#[from] components::Refused),
    /// A recipe whose components its list does not hold.
    #[error("{name}: its components are refused")]
    Components {
        /// The recipe's file.
        name: String,
        /// Why.
        #[source]
        cause: system::Unbuildable,
    },
    /// The toolchain names what the line's recipes cannot build.
    #[error("toolchain: the toolchain is refused")]
    Toolchain(#[source] toolchain::Unplanned),
    /// An input that is no recipe of the line: the edge from the recipe
    /// to it, as the one dependency model's engine refuses it.
    #[error("an input is no recipe of the line")]
    Unlined(#[source] atomos_graph::Error<String>),
    /// The line's inputs make a cycle: a recipe built, through its inputs,
    /// from itself -- each cycle by its way round, edge by edge.
    #[error("the line's inputs cannot be built each after its own: {}", .0.join("; "))]
    Cyclic(Vec<String>),
    /// A kernel recipe's configuration is not the one the line carries
    /// under its file's name: its name is no file's of the line's
    /// configurations, or the file carried there has another SHA-256 than
    /// the recipe's.
    #[error("{name}: the configuration {file} {why}")]
    Configuration {
        /// The recipe's file.
        name: String,
        /// The configuration's file, as the recipe names it.
        file: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// A kernel recipe's configuration that cannot be read from the
    /// line's data.
    #[error("{name}: the configuration {file} cannot be read from the line's data")]
    ConfigurationUnread {
        /// The recipe's file.
        name: String,
        /// The configuration's file, as the recipe names it.
        file: String,
        /// Why.
        #[source]
        error: std::io::Error,
    },
}

/// The recipe `text`, from the file named `name`: one whose build names no
/// component list ([`read_with`] reads one that does).
///
/// # Errors
///
/// [`Refused`], at the line and column of what is not a recipe; and
/// [`Refused::Unlisted`], a recipe whose build names a component list.
pub fn read(name: &str, text: &str) -> Result<Recipe, Refused> {
    read_with(name, text, &[])
}

/// The recipe `text`, from the file named `name`, its build's components
/// -- where it names a component list -- taken from that list among
/// `lists`, each by its file's name: made switches of its build, and the
/// build's whole set held to its record ([`system::Configure`]).
///
/// # Errors
///
/// [`Refused`], at the line and column of what is not a recipe;
/// [`Refused::Unlisted`], a list `lists` does not hold; and
/// [`Refused::Components`], a build the list does not name.
pub fn read_with(
    name: &str,
    text: &str,
    lists: &[(&str, &components::ComponentList)],
) -> Result<Recipe, Refused> {
    let mut recipe: Recipe = read_as(name, text)?;
    let Some(listed) = recipe.build.unlisted() else {
        return Ok(recipe);
    };
    let list = listed.list.to_string();
    let Some((_, components)) = lists.iter().find(|(named, _)| *named == list) else {
        return Err(Refused::Unlisted {
            name: name.to_owned(),
            list,
        });
    };
    recipe
        .build
        .listed(components)
        .map_err(|cause| Refused::Components {
            name: name.to_owned(),
            cause,
        })?;
    Ok(recipe)
}

/// A file of the line's, `text`, named `name`, read as what it is: a recipe
/// or a finished release ([`finished`]).
fn read_as<T: serde::de::DeserializeOwned>(name: &str, text: &str) -> Result<T, Refused> {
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

impl Layout {
    /// Where it puts `directory`.
    #[must_use]
    pub fn place(&self, directory: Directory) -> &'static str {
        match directory {
            Directory::Prefix => self.prefix,
            Directory::Libdir => self.libraries,
            Directory::Sysconfdir => self.configuration,
            Directory::Localstatedir => self.state,
            Directory::Runstatedir => self.runtime,
        }
    }

    /// Where it puts `directory`, relative to its prefix, as a Makefile
    /// that joins a directory to its prefix takes it (libcap's
    /// `$(lib_prefix)/$(lib)`): its parts below the prefix (`lib` for
    /// `/usr/lib` under `/usr`), climbing out of the prefix by `..` where
    /// it lies elsewhere (`../etc` for `/etc`) -- so that the prefix
    /// joined to it names the directory in any layout.
    #[must_use]
    pub fn relative(&self, directory: Directory) -> String {
        let parts = |path: &'static str| {
            path.split('/')
                .filter(|part| !part.is_empty())
                .collect::<Vec<&str>>()
        };
        let from = parts(self.prefix);
        let to = parts(self.place(directory));
        let common = from
            .iter()
            .zip(&to)
            .take_while(|(above, below)| above == below)
            .count();
        let mut path = vec![".."; from.len() - common];
        path.extend(&to[common..]);
        if path.is_empty() {
            ".".to_owned()
        } else {
            path.join("/")
        }
    }
}

/// A layout of the tests' own making, as a line lays one out: merged
/// `/usr`, one library directory, the system's state where the FHS puts it.
#[cfg(test)]
const LAYOUT: Layout = Layout {
    prefix: "/usr",
    libraries: "/usr/lib",
    configuration: "/etc",
    state: "/var",
    runtime: "/run",
};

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

/// The base line: the one processor baseline every recipe is compiled for
/// (decision 0301), the one build profile, and the layout every recipe
/// installs into -- `/usr`, one library directory, the system's state where
/// the FHS puts it. It describes the line, not a recipe, so that the engine
/// reads the base's places from it and links no recipe of the line, which
/// atomos-base-line holds (roadmap M24.4).
pub const BASE: Line = Line {
    baseline: BASELINE,
    profile: profile::PROFILE,
    layout: Layout {
        prefix: "/usr",
        libraries: "/usr/lib",
        configuration: "/etc",
        state: "/var",
        runtime: "/run",
    },
};

impl Recipe {
    /// The language whose half of the profile it builds with.
    #[must_use]
    pub fn language(&self) -> Language {
        self.build.language()
    }

    /// The recipe in `line` keyed by what it is given ([`key`]): its key
    /// and the places its build is laid with, each of what
    /// its build reads and of nothing else -- not its citations or reasons,
    /// its watch, the release's licence or how its source was
    /// authenticated, so that none of them rebuilds anything.
    ///
    /// # Errors
    ///
    /// [`Unkeyed`]: an input it declares that is not given, or one given
    /// that it does not declare.
    pub fn keyed(&self, line: &Line, given: &Given<'_>) -> Result<Keyed, Unkeyed> {
        key::keyed(self, line, given)
    }
}

/// Every path into an input's place that a switch's value names, held to an
/// input the recipe declares, which the plan lays there: every place the
/// value names, wherever it stands -- the whole value (SPIRV-Tools'
/// `SPIRV-Headers_SOURCE_DIR`), one entry of a list
/// (`/usr;/inputs/pcre2/usr`) or behind a flag
/// (`-I/inputs/pcre2/usr/include`).
///
/// # Errors
///
/// [`Contradiction::UndeclaredPlace`]: the first switch naming the place of
/// an input `inputs` does not declare.
fn places_declared(build: &Build, inputs: &Inputs) -> Result<(), Contradiction> {
    let place = format!("{}/", key::INPUTS);
    for switch in build.switches() {
        let Some(value) = switch.toggle().value() else {
            continue;
        };
        for within in value.split(place.as_str()).skip(1) {
            let named = within
                .split(|letter: char| !(letter.is_ascii_alphanumeric() || letter == '-'))
                .next()
                .unwrap_or_default();
            if inputs.of(named).is_none() {
                return Err(Contradiction::UndeclaredPlace {
                    switch: switch.spelled().to_owned(),
                    place: format!("{place}{named}"),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Contradiction;

    /// Requirement: the refusal of a directory where the build installs
    /// nothing itself is named for what it is, whichever build -- cargo or
    /// Go -- it is of (k3srecipe review, finding 8). Technique: the
    /// variant's name and its sentence. Oracle: the review's finding.
    #[test]
    fn a_directory_of_a_build_that_installs_nothing_is_named_so() {
        let refused = Contradiction::UninstalledDirectory("/usr/share/k3s".to_owned());
        assert_eq!(
            refused.to_string(),
            "/usr/share/k3s: cargo and go install nothing themselves, so no directory of their \
             build is installed whole: each file is declared with where the build leaves it"
        );
    }
}
