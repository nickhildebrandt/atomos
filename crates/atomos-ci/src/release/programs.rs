// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build programs`
//! ([`atomos_task_grammar::release::BUILD_PROGRAMS`]): the one way every
//! program a release carries is built ([decision
//! 0318](../../../../docs/decisions/0318-one-build-for-every-image.md), roadmap
//! M2.32) -- by the effect stage, the release step, the README and every hint
//! that tells a working copy how to build a program
//! ([`atomos_programs::BUILT_BY`]).
//!
//! **One set, built together.** The set is the command line, every program
//! the Debian package puts beside it, the tools a release is made with and
//! the atomos Desktop's programs, each with its profile: the release set,
//! derived from where each program is declared ([`crate::release::set`],
//! the one table of programs among them) and written down beside the
//! epoch generator's file, where the shell's steps read it
//! (`crates/atomos-epoch/data/release-set.tsv`, ci/release-flags.sh's
//! `release_set`). Cargo resolves the features of the packages one
//! build names together: a program built alone could be resolved with
//! other features than the release's, and so be other bytes (measured
//! 2026-12-23: `atomos-init` alone turned on another feature of `syn`;
//! 2026-12-24: built alone with the release's flags, it compiled 17 units
//! anew, `bitflags` without its feature `std`, and other bytes). The set is
//! therefore built in one cargo build a profile ([`profiles`]): each
//! profile's build resolves its own packages together -- the compositor's
//! `release-compositor` build its one package --, and every build of the
//! set the same packages, so that a program is resolved the same way every
//! time, never alone where the release has it with others. Stable
//! cargo has no workspace-wide unification yet (`resolver.feature-unification
//! = "workspace"` is `-Z feature-unification` in cargo 1.101); once it is
//! stable, the workspace sets it, and the set stops being what holds it.
//!
//! **Built as a release ships them.** Every build states the revision
//! (decision 0068): `ci/revision.py` computes it with Git itself, and cargo
//! sets `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE` for the build (`--config
//! env.*`). And every build writes the paths of the machine that built it
//! as neutral ones ([`Remaps`]): the checkout, cargo's home and rustup's
//! home as `crates/atomos-engine/data/release-paths` names them, and the
//! standard library's sources as the Rust project's own build names them,
//! `/rustc/<the compiler's commit>` -- the toolchain's `rust-src`
//! component holds a copy, and rustc names the copy instead for the code
//! of the library a program inlines, so the programs were other bytes with
//! the component than without it (found 2026-12-13). rustc takes the last
//! prefix that matches, so the library's comes after rustup's home, which
//! holds it. Stable cargo has no `trim-paths` yet; this is what it would do.
//! None takes what a caller's environment could have the compiler or cargo
//! do -- `RUSTFLAGS`, a wrapper, a time of its own, a profile's, a
//! platform's or the build's keys in cargo's environment form
//! ([`uninheritable`]) -- which would make other bytes or put them
//! elsewhere, and `RUSTFLAGS` would put the neutral paths aside. A
//! build for measuring (`--measured`) keeps the source paths, so that a
//! coverage report reads each line where the checkout is, and takes the
//! caller's flags and wrapper, which instrument it.
//!
//! **The Desktop's tree gathered.** Once built, the atomos Desktop as an
//! image with a desktop session carries it is gathered into
//! `<target>/release/desktop` ([`gathered`]): `atomos-manual-build desktop
//! build` lays every program of the Desktop root from the directory of its
//! profile, with the data each declares, and GLib's compiler compiles the
//! settings schemas, the one program the tree needs (§3), in each directory
//! of the tree that holds some ([`schema_directories`]) -- the one the tree
//! lays them in, where GLib is told of them on the machine -- read from the
//! tree, so that the place is written once, by the tree's own build.
//!
//! **The Manual built beside it.** With the Desktop's tree, the atomos
//! Manual its apps' Help opens is built into `<target>/release/manual`
//! ([`manual_laid`]): its diagrams drawn by Graphviz ([`DIAGRAMS`], a
//! program the CI's scripting runs and the manual's builder never does,
//! decision 0087), then its pages by `atomos-manual-build build manual`,
//! the same release tool, without the two hidden files a build leaves.
//! `atomos` takes it from beside its programs for every image with a
//! desktop session, and the release step packs it: what the one command
//! builds is everything a build of an image refuses without, so a working
//! copy that ran it builds a desktop machine. The crates' lists, which an
//! image's bill of materials reads where they are, are not among it: they
//! are ci/release-flags.sh's `release_lay`'s, and an image built without
//! them has a bill that says its programs' crates are not known.
//!
//! **The release step builds nothing new** (`--unchanged`): it asks for
//! the set again, the same way, and fails where cargo compiles anything
//! anew -- the package would hold programs the effect stage did not test.
//! The Desktop's tree and the Manual are laid anew all the same, from the
//! same programs and the same sources, as every run lays them.
//!
//! **The programs a machine's test alone runs** (`--tested`): the table's
//! set `tested`, which no image carries yet, built as they would ship, with
//! the release's flags, in cargo builds of their own, a profile each, after
//! the set's ([`crate::release::set::tested`]) -- so that the programs a
//! release ships keep the features cargo unified for them, and their bytes.
//! The release step never asks for these, and no package carries them; nor
//! does such a run lay the Desktop's tree or the Manual, which are the
//! release set's and laid by its run.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_programs::built_by::{self, Request};
use atomos_programs::{DESKTOP, MANUAL};
use atomos_syscall_process::supervision;

use super::set::{self, Kind};
use super::store;
use crate::process::Program;
use crate::task::Misread;

/// The platform a release is built for.
pub const PLATFORM: &str = "x86_64-unknown-linux-gnu";

/// The profile every program is built with but those whose panic strategy
/// needs another (`atomos_programs::Program::profile`), and the directory of
/// the target directory its programs are built into.
pub const RELEASE: &str = set::PROFILE;

/// The tool of the set that gathers the atomos Desktop's tree and builds
/// the atomos Manual, each into its directory of `<target>/release`
/// ([`atomos_programs::DESKTOP`], [`atomos_programs::MANUAL`], named once
/// for this driver and for `atomos`, which reads them): a tool the release
/// is made with and never ships (`host = "release-tool"`).
pub const RELEASE_TOOL: &str = "atomos-manual-build";

/// The program that draws the manual's diagrams with Graphviz into the
/// target directory it is handed, under the checkout (decision 0087): what
/// the manual's build reads and never runs.
pub const DIAGRAMS: &str = "ci/manual-diagrams.sh";

/// The page every build of the Manual has, the first a reader opens.
pub const INDEX: &str = "index.html";

/// The hidden files a build of the Manual leaves, no part of it: mdBook's
/// `.nojekyll`, a word to GitHub Pages, and the mark that tells the next
/// build it may empty the directory.
pub const UNSHIPPED: [&str; 2] = [".nojekyll", ".atomos-manual-build"];

/// How a settings schema's file is named (GIO's `GSettings` schemas).
pub const SCHEMA_SUFFIX: &str = ".gschema.xml";

/// The file of neutral paths, under the checkout, which the release
/// programs' recipe (roadmap M2.2) is to build at too.
pub const PLACES: &str = "crates/atomos-engine/data/release-paths";

/// Where a cargo home holds crates.io's crates, each unpacked into
/// `<name>-<version>`: the directory cargo names crates.io's sparse index
/// by, the same in every home since cargo 1.85 (the stable hash of its
/// source, which the advisory snapshot's index names too). A
/// directory of crates.io's crates a home reads instead ([`Remaps`]) is
/// written as this place of the neutral cargo home, so that a build from
/// either has the same bytes.
pub const CRATES_IO_SOURCES: &str = "registry/src/index.crates.io-1949cf8c6b5b557f";

/// The longest one cargo build of the set may take: the router's VM built
/// the release programs anew in 8 min 15 s on 6 cores (decision 0115), and
/// the desktop's at most quadruple that; a slower day ten times as long.
pub const WITHIN: Duration = Duration::from_hours(3);

/// How long the tools that answer at once may take.
const ASKED_WITHIN: Duration = Duration::from_secs(300);

/// The packages of `built`, each a package and its profile, by profile, a
/// cargo build each: [`RELEASE`] first, then the others by name, each
/// package once in the order `built` names it.
#[must_use]
pub fn profiles<'a>(
    built: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<(&'a str, Vec<&'a str>)> {
    let mut profiles: Vec<(&str, Vec<&str>)> = Vec::new();
    for (package, profile) in built {
        match profiles.iter_mut().find(|(of, _)| *of == profile) {
            Some((_, packages)) if packages.contains(&package) => {}
            Some((_, packages)) => packages.push(package),
            None => profiles.push((profile, vec![package])),
        }
    }
    profiles.sort_by_key(|(profile, _)| (*profile != RELEASE, *profile));
    profiles
}

/// The packages of the set's programs, each with its profile, in the set's
/// order.
fn packaged(set: &[set::Program]) -> impl Iterator<Item = (&str, &str)> {
    set.iter()
        .map(|program| (program.package.as_str(), program.profile.as_str()))
}

/// The neutral paths a release names the machine's by, as
/// [`PLACES`] writes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The checkout's.
    pub checkout: String,
    /// Cargo's home's.
    pub cargo_home: String,
    /// rustup's home's.
    pub rustup_home: String,
}

/// What makes [`PLACES`] unreadable, as the engine's build script refuses
/// it too.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misplaced {
    /// A line that is not a place and its path.
    #[error("\"{0}\" is no place and its absolute path of lower-case letters")]
    Unplaced(String),
    /// A place this does not read.
    #[error("{0} is no place this reads")]
    Unknown(String),
    /// A place said twice.
    #[error("\"{0}\" says a place a second time")]
    Twice(String),
    /// A place not said.
    #[error("the checkout, cargo-home and rustup-home are each to be named")]
    Unnamed,
}

/// [`PLACES`]'s text read: each line but the blank and those of a `#` a
/// place and its path, split at one space, the path absolute and of
/// lower-case letters and slashes, each place once.
///
/// # Errors
///
/// [`Misplaced`], at the first line that is.
pub fn read_places(text: &str) -> Result<Places, Misplaced> {
    let (mut checkout, mut cargo_home, mut rustup_home) = (None, None, None);
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((place, path)) = line.split_once(' ').filter(|(_, path)| neutral(path)) else {
            return Err(Misplaced::Unplaced(line.to_owned()));
        };
        let slot = match place {
            "checkout" => &mut checkout,
            "cargo-home" => &mut cargo_home,
            "rustup-home" => &mut rustup_home,
            other => return Err(Misplaced::Unknown(other.to_owned())),
        };
        if slot.replace(path.to_owned()).is_some() {
            return Err(Misplaced::Twice(line.to_owned()));
        }
    }
    match (checkout, cargo_home, rustup_home) {
        (Some(checkout), Some(cargo_home), Some(rustup_home)) => Ok(Places {
            checkout,
            cargo_home,
            rustup_home,
        }),
        _ => Err(Misplaced::Unnamed),
    }
}

/// Whether `path` is a neutral path: absolute, of lower-case letters and
/// slashes.
fn neutral(path: &str) -> bool {
    path.starts_with('/')
        && path
            .chars()
            .all(|character| character == '/' || character.is_ascii_lowercase())
}

/// The machine's paths a build writes as neutral ones, and those.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remaps {
    /// The checkout.
    pub checkout: PathBuf,
    /// Cargo's home.
    pub cargo_home: PathBuf,
    /// The directory cargo reads crates.io's crates from instead of
    /// crates.io, where its home names one ([`store::Crates::Directory`]).
    pub crates: Option<PathBuf>,
    /// rustup's home.
    pub rustup_home: PathBuf,
    /// The toolchain's root, whose `lib/rustlib/src/rust` holds the
    /// standard library's sources.
    pub sysroot: PathBuf,
    /// The compiler's commit, which the Rust project's build names the
    /// library's sources by.
    pub compiler: String,
    /// The neutral paths.
    pub neutral: Places,
}

impl Remaps {
    /// rustc's `--remap-path-prefix` arguments, in order: the checkout,
    /// cargo's home, a directory of crates.io's crates where the home reads
    /// one -- as the place crates.io's crates have in the neutral home
    /// ([`CRATES_IO_SOURCES`]), after the checkout and the home it may lie
    /// in --, rustup's home, and the standard library's sources last, as
    /// the last prefix that matches is the one rustc takes.
    #[must_use]
    pub fn flags(&self) -> Vec<String> {
        let crates = self.crates.as_ref().map(|directory| {
            (
                directory.clone(),
                format!("{}/{CRATES_IO_SOURCES}", self.neutral.cargo_home),
            )
        });
        [
            Some((self.checkout.clone(), self.neutral.checkout.clone())),
            Some((self.cargo_home.clone(), self.neutral.cargo_home.clone())),
            crates,
            Some((self.rustup_home.clone(), self.neutral.rustup_home.clone())),
            Some((
                self.sysroot.join("lib/rustlib/src/rust"),
                format!("/rustc/{}", self.compiler),
            )),
        ]
        .into_iter()
        .flatten()
        .map(|(from, to)| format!("--remap-path-prefix={}={to}", from.display()))
        .collect()
    }
}

/// What keeps a build from being made or checked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The revision could not be stated, said as the task says it.
    #[error(transparent)]
    Unstated(Box<crate::task::Error>),
    /// A file could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The neutral paths could not be read.
    #[error("{PLACES} does not name the neutral paths as it is to")]
    Misplaced(#[from] Misplaced),
    /// A program could not be run.
    #[error(transparent)]
    Program(#[from] supervision::Error),
    /// A program ran and failed; what it said is said above.
    #[error("{program} failed with status {status}")]
    Failed {
        /// The program and its arguments.
        program: String,
        /// Its status.
        status: i32,
    },
    /// The compiler is stated already, as another than the one that
    /// builds.
    #[error("{TOOLCHAIN} is set to \"{set}\", and the compiler says \"{said}\": unset it")]
    Toolchain {
        /// What the variable says.
        set: String,
        /// What the compiler says.
        said: String,
    },
    /// A tool answered out of its form.
    #[error("{program} answered without {what}")]
    Unanswered {
        /// The program and its arguments.
        program: String,
        /// What its answer lacks.
        what: &'static str,
    },
    /// A message of cargo's could not be read.
    #[error("cargo's message is no JSON of its own ({why}): {line}")]
    Message {
        /// The line.
        line: String,
        /// Why, as the JSON reader says it.
        why: String,
    },
    /// Cargo's messages could not be kept.
    #[error("cargo's messages could not be kept in {}", path.display())]
    Unkept {
        /// Where.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A set taken from the tests' store is no longer what its entry
    /// lists ([`store::unchanged`]).
    #[error("the programs laid are not the ones taken from the tests' store")]
    Untaken(#[source] Box<store::Untook>),
    /// The tests' store's record of what was taken could not be forgotten.
    #[error(transparent)]
    Store(Box<store::Error>),
    /// Cargo compiled something anew where nothing was to be.
    #[error(
        "cargo compiled {} anew: the programs are not the ones built and tested before",
        names.join(" ")
    )]
    Anew {
        /// What it compiled, by target.
        names: Vec<String>,
    },
    /// The Desktop's tree holds its settings schemas in no directory where
    /// it carries some, in one where it carries none, or in more than one.
    #[error(
        "the atomos Desktop's tree in {} holds its settings schemas in {} directories, and is \
         to in one where its programs declare any, and in none otherwise",
        into.display(),
        found.len()
    )]
    Unschemed {
        /// The tree.
        into: PathBuf,
        /// The directories that hold a schema.
        found: Vec<PathBuf>,
    },
    /// The release set could not be read from where its programs are
    /// declared.
    #[error("the release set could not be read")]
    Set(#[from] set::Unread),
    /// The set holds the Desktop's programs and not the tool that gathers
    /// its tree and builds its Manual.
    #[error(
        "the release set holds the atomos Desktop's programs and not {RELEASE_TOOL}, the release \
         tool that gathers its tree and builds its Manual"
    )]
    NoReleaseTool,
    /// The Manual's build ended without its first page.
    #[error(
        "the atomos Manual's build ended without its {INDEX} in {}",
        into.display()
    )]
    Unindexed {
        /// Where it was built.
        into: PathBuf,
    },
    /// The Desktop's tree or the Manual could not be laid.
    #[error("{} could not be laid", path.display())]
    Unlaid {
        /// Where.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// What an earlier run laid, or a hidden file a build of the Manual
    /// leaves, could not be removed.
    #[error("{} could not be removed", path.display())]
    Unremoved {
        /// What.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// The machine's paths of the checkout at `root` and the neutral ones
/// [`PLACES`] names: the homes as cargo and rustup find them, the
/// directory of crates.io's crates cargo's home names, and the
/// toolchain's root and commit as the checkout's rustc says them.
///
/// # Errors
///
/// [`PLACES`] unread or misplaced; cargo's home's configuration unread;
/// rustc not run, failed, or answered without its commit.
pub fn remaps(root: &Path) -> Result<Remaps, Error> {
    let path = root.join(PLACES);
    let text = fs::read_to_string(&path).map_err(|source| Error::Unread { path, source })?;
    let neutral = read_places(&text)?;
    let (cargo_home, crates, rustup_home) = homes_and_crates(&|name| std::env::var_os(name))?;
    let rustc = |words: &[&str]| answered(&Program::new("rustc").args(words).current_dir(root));
    let sysroot = PathBuf::from(rustc(&["--print", "sysroot"])?.trim_end());
    let compiler = commit_of(&rustc(&["-vV"])?)?;
    Ok(Remaps {
        checkout: root.to_path_buf(),
        cargo_home,
        crates,
        rustup_home,
        sysroot,
        compiler,
        neutral,
    })
}

/// cargo's and rustup's homes, as each finds its own: its variable, where
/// `variable` names it, or its directory in the user's home.
pub(crate) fn homes(variable: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> (PathBuf, PathBuf) {
    let of = |name: &str, directory: &str| match variable(name) {
        Some(set) => PathBuf::from(set),
        None => PathBuf::from(variable("HOME").unwrap_or_default()).join(directory),
    };
    (of("CARGO_HOME", ".cargo"), of("RUSTUP_HOME", ".rustup"))
}

/// cargo's home, the directory of crates.io's crates its configuration
/// names in their place, where it names one ([`store::crates`]), and
/// rustup's home, the homes as [`homes`] finds them by `variable`: what
/// [`Remaps`] writes as neutral paths.
///
/// # Errors
///
/// [`Error::Store`]: cargo's home's configuration unread, or no TOML.
pub(crate) fn homes_and_crates(
    variable: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<(PathBuf, Option<PathBuf>, PathBuf), Error> {
    let (cargo_home, rustup_home) = homes(variable);
    let crates = match store::crates(&cargo_home) {
        Ok(store::Crates::Directory(directory)) => Some(directory),
        Ok(_) => None,
        Err(error) => return Err(Error::Store(Box::new(error))),
    };
    Ok((cargo_home, crates, rustup_home))
}

/// The compiler's commit, as `rustc -vV` says it in `verbose`.
///
/// # Errors
///
/// [`Error::Unanswered`]: it says none.
fn commit_of(verbose: &str) -> Result<String, Error> {
    match verbose
        .lines()
        .find_map(|line| line.strip_prefix("commit-hash: "))
    {
        Some(commit) => Ok(commit.to_owned()),
        None => Err(Error::Unanswered {
            program: "rustc -vV".to_owned(),
            what: "its commit-hash",
        }),
    }
}

/// `value` as a basic string of TOML, as cargo's `--config` reads it.
fn toml_string(value: &str) -> String {
    let mut written = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => written.push_str("\\\""),
            '\\' => written.push_str("\\\\"),
            control if control.is_control() => {
                let _ = write!(written, "\\u{:04X}", u32::from(control));
            }
            other => written.push(other),
        }
    }
    written.push('"');
    written
}

/// The `--config` arguments every cargo build of the set takes: the
/// revision `stated`, a variable each, and where `remaps` is given the
/// release's platform's flags that write the machine's paths as neutral
/// ones (cargo joins them to `.cargo/config.toml`'s).
#[must_use]
pub fn configured(stated: &[(String, String)], remaps: Option<&Remaps>) -> Vec<String> {
    let mut arguments = Vec::new();
    for (name, value) in stated {
        arguments.push("--config".to_owned());
        arguments.push(format!("env.{name}={}", toml_string(value)));
    }
    if let Some(remaps) = remaps {
        let flags: Vec<String> = remaps
            .flags()
            .iter()
            .map(|flag| toml_string(flag))
            .collect();
        arguments.push("--config".to_owned());
        arguments.push(format!(
            "target.{PLATFORM}.rustflags=[{}]",
            flags.join(", ")
        ));
    }
    arguments
}

/// The targets cargo's JSON messages `messages` say it compiled anew rather
/// than found built, by name, each once.
///
/// # Errors
///
/// [`Error::Message`] for a line that is no JSON.
pub fn anew(messages: &str) -> Result<Vec<String>, Error> {
    let mut names = Vec::new();
    for line in messages.lines().filter(|line| !line.trim().is_empty()) {
        let message: atomos_json::Value =
            atomos_json::from_str(line).map_err(|source| Error::Message {
                line: line.to_owned(),
                why: atomos_error::said(&source),
            })?;
        let artefact =
            message.get("reason").and_then(atomos_json::Value::as_str) == Some("compiler-artifact");
        let fresh = message.get("fresh").and_then(atomos_json::Value::as_bool);
        let name = message
            .pointer("/target/name")
            .and_then(atomos_json::Value::as_str);
        if let (true, Some(false), Some(name)) = (artefact, fresh, name)
            && !names.iter().any(|known| known == name)
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// A build of the set asked for.
#[derive(Debug, Clone)]
pub struct Asked<'a> {
    /// The checkout.
    pub root: &'a Path,
    /// The release set built, a cargo build a profile.
    pub set: &'a [set::Program],
    /// The programs a machine's test alone runs, each package with its
    /// profile, built after the set in cargo builds of their own
    /// ([`set::tested`]).
    pub tested: &'a [(String, String)],
    /// The `--config` arguments ([`configured`]).
    pub configured: &'a [String],
    /// The target directory, absolute ([`target_of`]).
    pub target: &'a Path,
    /// Whether cargo may compile nothing anew.
    pub unchanged: bool,
    /// Where cargo's JSON messages are added, where anywhere.
    pub messages: Option<&'a Path>,
    /// Whether the build is for measuring, and so takes the caller's
    /// compiler flags and wrappers, which instrument it ([`uninherited`]).
    pub measured: bool,
}

/// The set built as [`Asked`] says, one cargo build a profile, and the
/// Desktop's tree gathered and its Manual built where the set holds its
/// programs ([`beside`]).
///
/// # Errors
///
/// A build failed, or with `unchanged` compiled anything anew
/// ([`Error::Anew`]); the messages could not be kept; the tree could not be
/// gathered, or the Manual built.
pub fn build(asked: &Asked<'_>, output: &Output) -> Result<(), Error> {
    let mut compiled = compile(asked, output)?;
    if asked.unchanged && !compiled.is_empty() {
        compiled.sort();
        compiled.dedup();
        return Err(Error::Anew { names: compiled });
    }
    beside(asked, output)
}

/// The set built as [`Asked`] says, one cargo build a profile, the
/// programs a machine's test alone runs after it: what cargo compiled
/// anew, by target.
///
/// # Errors
///
/// A build failed; the messages could not be kept.
#[expect(
    clippy::disallowed_methods,
    reason = "the CI's own record of a release build's messages, appended on the build host: no state of a machine, in no image (§5d rule 52)"
)]
fn compile(asked: &Asked<'_>, output: &Output) -> Result<Vec<String>, Error> {
    let inherited: Vec<OsString> = std::env::vars_os().map(|(name, _)| name).collect();
    let cargo = || {
        uninherited(
            Program::cargo()
                .current_dir(asked.root)
                .env("CARGO_TARGET_DIR", asked.target),
            asked.measured,
            &inherited,
        )
    };
    let mut kept = asked
        .messages
        .map(|path| {
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map(|file| (path, file))
                .map_err(|source| Error::Unkept {
                    path: path.to_path_buf(),
                    source,
                })
        })
        .transpose()?;
    let mut compiled = Vec::new();
    let tested = profiles(
        asked
            .tested
            .iter()
            .map(|(package, profile)| (package.as_str(), profile.as_str())),
    );
    for (profile, packages) in profiles(packaged(asked.set)).into_iter().chain(tested) {
        let build = cargo()
            .args([
                "build",
                "--quiet",
                "--profile",
                profile,
                "--message-format=json-render-diagnostics",
            ])
            .args(asked.configured)
            .args(packages.iter().flat_map(|package| ["-p", package]));
        output.note(&format!(
            "the programs of the {profile} profile, as a release builds them: {}",
            packages.join(" ")
        ));
        let said = build.output(WITHIN)?;
        output.relayed(&said.errors);
        if let Some((path, file)) = &mut kept {
            file.write_all(&said.output)
                .map_err(|source| Error::Unkept {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
        if !said.exit.success() {
            return Err(Error::Failed {
                program: build.said(),
                status: said.exit.status(),
            });
        }
        compiled.extend(anew(&String::from_utf8_lossy(&said.output))?);
    }
    Ok(compiled)
}

/// The set of the checkout at `root` that `chosen` names built as a
/// release builds it, into `target`, cargo's messages added to `messages`:
/// what the tests' store's own unit builds an entry of
/// ([`super::store`]), the Desktop's tree and the Manual not laid -- every
/// run lays them anew from the programs it takes.
///
/// # Errors
///
/// The revision not stated, the neutral paths unread, a build failed.
pub fn compiled(
    root: &Path,
    chosen: &Chosen,
    target: &Path,
    messages: Option<&Path>,
    output: &Output,
) -> Result<(), Error> {
    let stated = stated(root)?;
    let remaps = remaps(root)?;
    let configured = configured(&stated, Some(&remaps));
    compile(
        &Asked {
            root,
            set: &chosen.set,
            tested: &chosen.tested,
            configured: &configured,
            target,
            unchanged: false,
            messages,
            measured: false,
        },
        output,
    )
    .map(drop)
}

/// The tools the release is made with of `asked`'s set built in its
/// checkout, alone: what a run that took the set from the tests' store
/// builds itself, since a tool's bytes hold the path of the checkout it was
/// compiled in, where it reads its sources ([`store::Build`]). A tool never
/// ships: that cargo resolves its features without the set's changes none
/// of the programs a machine carries.
///
/// # Errors
///
/// The build failed.
pub fn tools_built(asked: &Asked<'_>, output: &Output) -> Result<(), Error> {
    let tools: Vec<set::Program> = asked
        .set
        .iter()
        .filter(|program| program.kind == Kind::ReleaseTool)
        .cloned()
        .collect();
    if tools.is_empty() {
        return Ok(());
    }
    compile(
        &Asked {
            set: &tools,
            tested: &[],
            unchanged: false,
            ..*asked
        },
        output,
    )
    .map(drop)
}

/// The Desktop's tree gathered and its Manual built from the programs in
/// `asked`'s target directory, where the set holds the Desktop's: laid
/// anew every run, from the programs built or taken
/// ([`super::store::take`]).
///
/// # Errors
///
/// The set holds the Desktop's programs and not the tool that lays them;
/// the tree could not be gathered, or the Manual built.
pub fn beside(asked: &Asked<'_>, output: &Output) -> Result<(), Error> {
    let desktop: Vec<&set::Program> = asked
        .set
        .iter()
        .filter(|program| program.kind == Kind::Desktop)
        .collect();
    if !desktop.is_empty() {
        if !asked
            .set
            .iter()
            .any(|program| program.kind == Kind::ReleaseTool && program.program == RELEASE_TOOL)
        {
            return Err(Error::NoReleaseTool);
        }
        let release = asked.target.join(RELEASE);
        // The tool, asked in the checkout for one of its builds into a
        // directory of the target's release.
        let tool = |built: &str, into: &Path| {
            Program::new(release.join(RELEASE_TOOL))
                .args(["build", built, "--into"])
                .arg(into)
                .env("CARGO_TARGET_DIR", asked.target)
                .current_dir(asked.root)
        };
        let into = release.join(DESKTOP);
        // The Desktop carries settings schemas where one of its programs
        // declares one, which the tree then holds in one directory.
        let schemas = desktop.iter().any(|program| program.schema);
        gathered(&into, &tool("desktop", &into), (&compiler, schemas), output)?;
        let manual = release.join(MANUAL);
        let drawing = Program::new(asked.root.join(DIAGRAMS))
            .arg(asked.target)
            .current_dir(asked.root);
        manual_laid(&manual, (&drawing, &tool("manual", &manual)), output)?;
    }
    Ok(())
}

/// What `step` said relayed, and its failure said where it failed.
///
/// # Errors
///
/// It could not be run, or failed ([`Error::Failed`]).
fn ran(step: &Program, output: &Output) -> Result<(), Error> {
    let said = step.output(WITHIN)?;
    output.relayed(&said.output);
    output.relayed(&said.errors);
    if said.exit.success() {
        Ok(())
    } else {
        Err(Error::Failed {
            program: step.said(),
            status: said.exit.status(),
        })
    }
}

/// `into` laid anew by `lay`: whatever an earlier run laid there goes
/// first, and where `lay` fails, what it laid goes with it -- its own error
/// the one said.
///
/// # Errors
///
/// `into` could not be emptied ([`Error::Unremoved`]), or what `lay` met.
fn anew_at(into: &Path, lay: impl FnOnce() -> Result<(), Error>) -> Result<(), Error> {
    match fs::remove_dir_all(into) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(Error::Unremoved {
                path: into.to_path_buf(),
                source: error,
            });
        }
        _ => {}
    }
    let laid = lay();
    if laid.is_err() {
        let _ = fs::remove_dir_all(into);
    }
    laid
}

/// The atomos Manual's HTML laid at `into`: its diagrams drawn by
/// `drawing` ([`DIAGRAMS`]), then its pages built by `pages`
/// (`atomos-manual-build build manual --into`), and the hidden files a
/// build leaves ([`UNSHIPPED`]) taken away. Whatever an earlier run laid
/// there goes first, and where a step fails, what it laid goes with it.
///
/// # Errors
///
/// A step failed; `into` could not be emptied, or a hidden file taken
/// away; the build ended without the manual's first page
/// ([`Error::Unindexed`]).
pub fn manual_laid(
    into: &Path,
    (drawing, pages): (&Program, &Program),
    output: &Output,
) -> Result<(), Error> {
    anew_at(into, || {
        ran(drawing, output)?;
        ran(pages, output)?;
        for hidden in UNSHIPPED {
            match fs::remove_file(into.join(hidden)) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(Error::Unremoved {
                        path: into.join(hidden),
                        source: error,
                    });
                }
                _ => {}
            }
        }
        if into.join(INDEX).is_file() {
            Ok(())
        } else {
            Err(Error::Unindexed {
                into: into.to_path_buf(),
            })
        }
    })
}

/// `program` given none of what a caller's environment could have the
/// compiler or cargo do, of the variables named `inherited`
/// ([`uninheritable`]), as a release's build takes none, unless `measured`:
/// a build for measuring is instrumented by the caller's flags and wrapper.
#[must_use]
pub fn uninherited(mut program: Program, measured: bool, inherited: &[OsString]) -> Program {
    if !measured {
        let named = atomos_cargo::environment::UNINHERITED.map(OsString::from);
        for name in named
            .iter()
            .chain(inherited)
            .filter(|name| uninheritable(name))
        {
            program = program.env_remove(name);
        }
    }
    program
}

/// What cargo reads of its environment and keeps of no release's own: the
/// flags, wrappers and time `build release` takes none of
/// ([`atomos_cargo::environment::UNINHERITED`]), and cargo's environment form
/// of its configuration's codegen keys -- a profile's (`CARGO_PROFILE_*`), a
/// platform's (`CARGO_TARGET_<triple>_*`) and the build's (`CARGO_BUILD_*`, its
/// target among them) -- which make other bytes or put them elsewhere.
/// The number of jobs, cargo's home and the target directory are the
/// machine's, and stay.
#[must_use]
pub fn uninheritable(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    atomos_cargo::environment::UNINHERITED.contains(&name.as_ref())
        || name.starts_with("CARGO_PROFILE_")
        || (name.starts_with("CARGO_TARGET_") && name != "CARGO_TARGET_DIR")
        || (name.starts_with("CARGO_BUILD_") && name != "CARGO_BUILD_JOBS")
}

/// The target directory a build of the checkout at `root` goes into, made
/// absolute: `given`, against the caller's working directory, or cargo's
/// own answer.
///
/// # Errors
///
/// `given` cannot be made absolute, or cargo could not say.
pub fn target_of(root: &Path, given: Option<&Path>) -> Result<PathBuf, Error> {
    match given {
        Some(given) => std::path::absolute(given).map_err(|source| Error::Unread {
            path: given.to_path_buf(),
            source,
        }),
        None => target_directory(&Program::cargo().current_dir(root)),
    }
}

/// GLib's compiler of the settings schemas in the directory `schemas`,
/// strict, into that directory.
#[must_use]
pub fn compiler(schemas: &Path) -> Program {
    Program::new("glib-compile-schemas")
        .arg("--strict")
        .arg("--targetdir")
        .arg(schemas)
        .arg(schemas)
}

/// The directories of the tree at `into` that hold a settings schema (a
/// `*.gschema.xml`), in order: where the tree's own build put them, read
/// from the tree rather than written a second time. A link is not
/// followed.
///
/// # Errors
///
/// A directory could not be read.
pub fn schema_directories(into: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut found = Vec::new();
    let mut open = vec![into.to_path_buf()];
    while let Some(directory) = open.pop() {
        let mut holds = false;
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                open.push(entry.path());
            } else if kind.is_file() && entry.file_name().to_string_lossy().ends_with(SCHEMA_SUFFIX)
            {
                holds = true;
            }
        }
        if holds {
            found.push(directory);
        }
    }
    found.sort();
    Ok(found)
}

/// The Desktop's tree laid at `into` by `tool`, its schemas compiled by
/// `compiler` in the one directory of the tree that holds them and made
/// readable by all, where `schemas` says the tree carries some: whatever an
/// earlier run laid there goes first, and where a step fails, what it laid
/// goes with it.
///
/// # Errors
///
/// A step failed; `into` could not be emptied or read, or a schemas' file
/// made readable; the tree holds its schemas in no directory, where it
/// carries some, or in more than one ([`Error::Unschemed`]), of which GLib
/// would read one alone.
pub fn gathered(
    into: &Path,
    tool: &Program,
    (compiler, schemas): (&dyn Fn(&Path) -> Program, bool),
    output: &Output,
) -> Result<(), Error> {
    let unlaid = |source| Error::Unlaid {
        path: into.to_path_buf(),
        source,
    };
    anew_at(into, || {
        ran(tool, output)?;
        let found = schema_directories(into).map_err(unlaid)?;
        match (found.as_slice(), schemas) {
            ([], false) => Ok(()),
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the schemas the compiler just wrote, readable by every account"
            )]
            ([directory], true) => {
                ran(&compiler(directory), output)?;
                fs::set_permissions(
                    directory.join("gschemas.compiled"),
                    fs::Permissions::from_mode(0o644),
                )
                .map_err(unlaid)
            }
            _ => Err(Error::Unschemed {
                into: into.to_path_buf(),
                found,
            }),
        }
    })
}

/// The target directory cargo builds into, as it says it.
fn target_directory(cargo: &Program) -> Result<PathBuf, Error> {
    let metadata = cargo
        .clone()
        .args(["metadata", "--format-version", "1", "--no-deps"]);
    let said = answered(&metadata)?;
    let read: atomos_json::Value =
        atomos_json::from_str(&said).map_err(|source| Error::Message {
            line: said.clone(),
            why: atomos_error::said(&source),
        })?;
    read.get("target_directory")
        .and_then(atomos_json::Value::as_str)
        .map(PathBuf::from)
        .ok_or_else(|| Error::Unanswered {
            program: metadata.said(),
            what: "its target_directory",
        })
}

/// What `program` answered on its standard output, where it succeeded.
fn answered(program: &Program) -> Result<String, Error> {
    let said = program.output(ASKED_WITHIN)?;
    if !said.exit.success() {
        return Err(Error::Failed {
            program: format!(
                "{} ({})",
                program.said(),
                String::from_utf8_lossy(&said.errors).trim()
            ),
            status: said.exit.status(),
        });
    }
    Ok(String::from_utf8_lossy(&said.output).into_owned())
}

/// What `build programs`, as `invocation` reads it, asks besides the set.
///
/// # Errors
///
/// [`Misread`], a fault of the tree.
pub fn requested(invocation: &Invocation) -> Result<Request, Misread> {
    built_by::requested(invocation).map_err(|error| Misread::Unreadable {
        of: "build programs' --target or --messages".to_owned(),
        why: atomos_error::said(&error),
    })
}

/// What states the revision of the checkout at a path: its variables and
/// their values ([`stated`]).
pub type Stating = dyn Fn(&Path) -> Result<Vec<(String, String)>, Error>;

/// What a build makes: the release set, or the programs a machine's test
/// alone runs, each package with its profile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chosen {
    /// The release set.
    pub set: Vec<set::Program>,
    /// The programs a machine's test alone runs.
    pub tested: Vec<(String, String)>,
}

/// What `request` builds of the checkout at `root`, read from where each
/// program is declared: the release set ([`set::of`]), or with `--tested`
/// the programs a machine's test alone runs ([`set::tested`]).
///
/// # Errors
///
/// [`Error::Set`]: the files cannot be read, or say no set.
pub fn chosen(root: &Path, request: &Request) -> Result<Chosen, Error> {
    let tree = set::files(root)?;
    if request.tested {
        let table = tree
            .file(set::TABLE)
            .ok_or_else(|| set::Unread::File(format!("{} is not there", set::TABLE)))?;
        Ok(Chosen {
            set: Vec::new(),
            tested: set::tested(&String::from_utf8_lossy(table))?,
        })
    } else {
        Ok(Chosen {
            set: set::of(&tree)?,
            tested: Vec::new(),
        })
    }
}

/// What states the key of a part of the checkout at a path, its revision
/// stated: the key, or why there is none, and the commit its working tree
/// is, where it is one ([`store::keyed`]).
pub type Keying = dyn Fn(
    &Path,
    store::Part,
    &[(String, String)],
) -> (Result<store::Key, store::Error>, Option<String>);

/// `build programs` run in the checkout at `root` for what is `chosen`,
/// the revision stated by `stated` and the key by `keyed`, the tests'
/// store found at `places`: its status. Where the caller noted the
/// signals, one ends the build with its process group, and the status is
/// `128 + n`, as `build release`'s.
pub fn main(
    output: &Output,
    root: &Path,
    (chosen, request): (&Chosen, &Request),
    (stated, keyed): (&Stating, &Keying),
    places: &store::Places,
) -> std::process::ExitCode {
    let made = (|| {
        let stated = stated(root)?;
        let remaps = if request.measured {
            None
        } else {
            Some(remaps(root)?)
        };
        let configured = configured(&stated, remaps.as_ref());
        let target = target_of(root, request.target.as_deref())?;
        let asked = Asked {
            root,
            set: &chosen.set,
            tested: &chosen.tested,
            configured: &configured,
            target: &target,
            unchanged: request.unchanged,
            messages: request.messages.as_deref(),
            measured: request.measured,
        };
        provided(&asked, request, (&stated, keyed), places, output)?;
        Ok(target)
    })();
    match made {
        Ok(target) => {
            output.note(&format!(
                "built: {} program(s) in {}",
                chosen.set.len() + chosen.tested.len(),
                target.join(RELEASE).display()
            ));
            std::process::ExitCode::SUCCESS
        }
        Err(Error::Program(supervision::Error::Interrupted { program, signal })) => {
            output.error(&format!("{program} was ended by signal {signal}"));
            std::process::ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX))
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            std::process::ExitCode::FAILURE
        }
    }
}

/// The programs `asked` names laid in its target directory, each said on a
/// line of its own from which builds per key are counted, the key stated
/// on every path: built for measuring, never from the store (`release:
/// built <key>: <why>`); under `--unchanged`, a set taken from the tests'
/// store held to its entry's sums ([`store::unchanged`], `release:
/// unchanged <key>, as taken ...`), any other to cargo's word that it
/// compiled nothing anew (`release: unchanged <key>, as cargo ...`), but in
/// a run that publishes, which trusts nothing taken; otherwise taken from
/// the store where the run may and the store holds or builds its key
/// (`release: taken <key> <digest>`), or built by the run itself -- a run
/// that publishes always ([`store::provided`]) -- (`release: built <key>:
/// <why>`), what was taken before forgotten first; the Desktop's tree and
/// the Manual laid beside either.
///
/// # Errors
///
/// A build failed; a set taken is no longer what its entry lists; what
/// was taken could not be forgotten.
fn provided(
    asked: &Asked<'_>,
    request: &Request,
    (stated, keyed): (&[(String, String)], &Keying),
    places: &store::Places,
    output: &Output,
) -> Result<(), Error> {
    let part = store::Part::of(request.tested);
    let (key, named) = keyed(asked.root, part, stated);
    let name = key
        .as_ref()
        .map_or_else(|_| "(no key)".to_owned(), store::Key::name);
    // Every build of the run's own said, with why: what was taken before
    // is forgotten first, as the build lays other programs in its place.
    let built = |why: &str| -> Result<(), Error> {
        store::forget(asked.target, part).map_err(|error| Error::Store(Box::new(error)))?;
        build(asked, output)?;
        output.note(&format!("release: built {name}: {why}"));
        Ok(())
    };
    if request.measured {
        return built("a build for measuring keeps the source paths, and takes nothing");
    }
    // A run that publishes holds what is laid to cargo's word alone: a set
    // taken is compiled anew, refused.
    if request.unchanged && !store::publishing(places.tier.as_deref()) {
        let taken = match &key {
            Ok(key) => store::unchanged(asked.target, key),
            Err(_) => Ok(None),
        };
        return match taken {
            Ok(Some(entry)) => {
                output.note(&format!(
                    "release: unchanged {entry}, as taken from the tests' store"
                ));
                beside(asked, output)
            }
            Ok(None) => {
                build(asked, output)?;
                output.note(&format!(
                    "release: unchanged {name}, as cargo compiled nothing anew"
                ));
                Ok(())
            }
            Err(untook) => Err(Error::Untaken(Box::new(untook))),
        };
    }
    // The checkout as the driver found it, absolute: one that is not the
    // unit cannot be asked of ([`store::speakable`]), and the run builds.
    let asking = store::Asking {
        places,
        checkout: asked.root,
        target: asked.target,
        ask: &store::ask,
    };
    match store::provided(&asking, key.as_ref(), named.as_deref(), output) {
        store::Provision::Taken(taken) => {
            output.note(&format!("release: taken {} {}", taken.name, taken.digest));
            tools_built(asked, output)?;
            beside(asked, output)
        }
        store::Provision::Built { why, .. } => built(&why),
    }
}

/// The revision the checkout at `root` is, as `ci/revision.py` states it
/// (decision 0068).
///
/// # Errors
///
/// [`Error::Unstated`], with what it said.
pub fn stated(root: &Path) -> Result<Vec<(String, String)>, Error> {
    let mut stated =
        crate::task::revision(root).map_err(|error| Error::Unstated(Box::new(error)))?;
    let verbose = answered(&Program::new("rustc").arg("-vV").current_dir(root))?;
    let preset = std::env::var(TOOLCHAIN).ok();
    stated.push((
        TOOLCHAIN.to_owned(),
        toolchain(&verbose, preset.as_deref())?,
    ));
    Ok(stated)
}

/// The variable that states the compiler a build is made with, as
/// atomos-revision names it (`atomos_revision::TOOLCHAIN`, which a build
/// script alone links).
pub const TOOLCHAIN: &str = "ATOMOS_TOOLCHAIN";

/// The compiler as `rustc -vV` says it in `verbose`, its release and its
/// commit (Q-328), which the record of every image the programs build
/// names, and a build from a record holds the atomos that builds to.
/// Cargo lets a variable already set win over its own configuration's, so
/// one `preset` that says another is refused, as `ci/revision.py` refuses
/// a revision handed it: the tooling vouches for what it asked the
/// compiler.
///
/// # Errors
///
/// [`Error::Unanswered`]: `verbose` says no release or no commit;
/// [`Error::Toolchain`]: `preset` names another compiler.
fn toolchain(verbose: &str, preset: Option<&str>) -> Result<String, Error> {
    let Some(release) = verbose
        .lines()
        .find_map(|line| line.strip_prefix("release: "))
    else {
        return Err(Error::Unanswered {
            program: "rustc -vV".to_owned(),
            what: "its release",
        });
    };
    let said = format!("{release} {}", commit_of(verbose)?);
    match preset {
        Some(set) if set != said => Err(Error::Toolchain {
            set: set.to_owned(),
            said,
        }),
        _ => Ok(said),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_output::Output;
    use atomos_programs::{DESKTOP, MANUAL};
    use atomos_syscall_process::supervision;

    use super::{
        Asked, Chosen, Error, Misplaced, PLACES, PLATFORM, Places, RELEASE, RELEASE_TOOL, Remaps,
        Request, SCHEMA_SUFFIX, anew, build, chosen, compiler, configured, gathered, main,
        profiles, read_places, remaps, requested, target_directory, target_of, toolchain,
    };
    use crate::process::Program;
    use crate::release::set::{self, Kind};
    use crate::release::store;

    /// The neutral paths, as the checkout this crate is in holds them
    /// ([`PLACES`]).
    const NEUTRAL: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/atomos-engine/data/release-paths"
    );

    /// The command line's manifest, which says what its Debian package
    /// ships.
    const COMMAND_LINE_MANIFEST: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/atomos-cli/Cargo.toml"
    );

    /// The checkout this crate is in: the parent of its crates, beneath
    /// which every file the set is read from lies.
    fn checkout() -> &'static Path {
        let crates = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates"));
        crates.parent().expect("the checkout the crates are in")
    }

    /// The release set of the checkout this crate is in.
    fn the_set() -> Vec<set::Program> {
        chosen(checkout(), &Request::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .set
    }

    /// A program of a set: `package`'s program of its name, of the profile
    /// `profile`, as `kind`.
    fn member(package: &str, profile: &str, kind: Kind) -> set::Program {
        set::Program {
            package: package.to_owned(),
            manifest: format!("crates/{package}/Cargo.toml"),
            program: package.to_owned(),
            kind,
            profile: profile.to_owned(),
            schema: false,
            directory: (kind != Kind::ReleaseTool).then(|| "usr/lib/atomos".to_owned()),
        }
    }

    /// `words`, the program's name left out, read by the driver's tree:
    /// what the reader refuses, or what `build programs` asks besides the
    /// set.
    fn read(words: &[&str]) -> Result<Request, atomos_arguments::Error> {
        let words: Vec<std::ffi::OsString> = words.iter().map(std::ffi::OsString::from).collect();
        match atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &atomos_arguments::Environment::default(),
        )? {
            atomos_arguments::Asked::Run(invocation) => {
                assert!(
                    std::ptr::eq(
                        invocation.command(),
                        &raw const atomos_task_grammar::release::BUILD_PROGRAMS
                    ),
                    "{words:?}"
                );
                Ok(requested(&invocation).expect("read as the tree declares it"))
            }
            other => panic!("{words:?}: {other:?}"),
        }
    }

    /// Verifies: REQ-CI-493.
    /// Requirement: the set is the command line, every program the table
    /// derives beside it, the tools and every program of the Desktop root,
    /// in that order, each with the table's profile, directory and schema
    /// (decision 0318), as the release set reads them from where each is
    /// declared. Technique: equivalence of two readings of the one table --
    /// the release set's of the files, the compiled table's of the crate.
    /// Oracle: `atomos_programs::beside` and `atomos_programs::desktop`.
    #[test]
    fn the_set_is_the_command_line_the_programs_beside_it_the_tools_and_the_desktop_s() {
        let of = |program: &atomos_programs::Program, kind| {
            (
                program.name.to_owned(),
                kind,
                program.profile.to_owned(),
                program.carries(atomos_programs::Datum::Schema),
                Some(program.role.directory().trim_start_matches('/').to_owned()),
            )
        };
        let mut expected = vec![(
            "atomos".to_owned(),
            Kind::CommandLine,
            RELEASE.to_owned(),
            false,
            Some(set::CLI_DIRECTORY.to_owned()),
        )];
        expected.extend(
            atomos_programs::beside()
                .into_iter()
                .map(|program| of(program, Kind::Beside)),
        );
        expected.push((
            RELEASE_TOOL.to_owned(),
            Kind::ReleaseTool,
            RELEASE.to_owned(),
            false,
            None,
        ));
        expected.extend(
            atomos_programs::desktop()
                .into_iter()
                .map(|program| of(program, Kind::Desktop)),
        );
        let read: Vec<_> = the_set()
            .into_iter()
            .map(|program| {
                (
                    program.program,
                    program.kind,
                    program.profile,
                    program.schema,
                    program.directory,
                )
            })
            .collect();
        assert_eq!(read, expected);
        assert!(
            read.iter().any(|(_, _, profile, _, _)| profile != RELEASE),
            "the compositor's profile unwinds"
        );
        assert!(
            read.iter().any(|(_, _, _, schema, _)| *schema),
            "the Desktop carries settings schemas"
        );
        // Each program beside the command line where the package puts it
        // and an image lays it (decision 0069): the table's own path.
        for program in atomos_programs::beside() {
            assert_eq!(
                program.path,
                format!("/usr/lib/atomos/{}", program.name),
                "{}",
                program.name
            );
        }
    }

    /// Requirement: the release set written beside the epoch generator's
    /// file, which the shell's steps read, holds the compositor with its own
    /// profile, and the generator's root `release` -- what cargo resolves
    /// for the one invocation of the release profile -- holds none of its
    /// package (the coordinator's ruling, 2026-12-25: the compositor is a
    /// member; the root stays the release profile's). Technique: the
    /// checkout's own files. Oracle: the table's row of the compositor.
    #[test]
    fn the_written_set_holds_the_compositor_with_its_profile_and_the_root_holds_none_of_it() {
        let compositor = atomos_programs::program("atomos-compositor").expect("in the table");
        assert_ne!(compositor.profile, RELEASE, "it unwinds");
        let written = std::fs::read_to_string(checkout().join(set::PATH)).expect("the set's file");
        assert_eq!(
            written,
            set::written(&the_set()),
            "the file is what the tree says"
        );
        assert!(
            written.lines().any(|line| line.starts_with(&format!(
                "atomos-compositor\tatomos-compositor\tdesktop\t{}\t",
                compositor.profile
            ))),
            "{written}"
        );
        let root: Vec<String> = set::together(&the_set())
            .into_iter()
            .map(|program| program.package)
            .collect();
        assert!(
            !root.iter().any(|package| package == compositor.package),
            "{root:?}"
        );
    }

    /// Verifies: REQ-CI-493.
    /// Requirement: the Debian package ships the set's command line, under
    /// the name its package builds, and every program beside it, each in
    /// `/usr/lib/atomos` (decision 0069), and nothing else of
    /// `target/release` but directories. Technique: equivalence of
    /// the package's assets, read as cargo-deb reads them, with the set.
    /// Oracle: atomos-cli's manifest.
    #[test]
    fn the_debian_package_ships_the_set_s_command_line_and_every_program_beside_it() {
        let text = std::fs::read_to_string(COMMAND_LINE_MANIFEST).expect("atomos-cli's manifest");
        let manifest = atomos_cargo_workspace::manifest::read(&text)
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        assert_eq!(manifest.name.as_deref(), Some("atomos-cli"));
        assert!(
            manifest.binaries.iter().any(|bin| bin == "atomos"),
            "{:?}",
            manifest.binaries
        );
        let mut packaged = BTreeSet::new();
        for asset in &manifest.assets {
            if let Some(program) = asset
                .source
                .as_deref()
                .and_then(|source| source.strip_prefix("target/release/"))
                .filter(|path| !path.contains('/'))
            {
                packaged.insert((
                    program.to_owned(),
                    asset.destination.clone().unwrap_or_default(),
                ));
            }
        }
        let shipped: BTreeSet<(String, String)> = the_set()
            .into_iter()
            .filter(|program| program.kind.packaged())
            .map(|program| (program.program, "usr/lib/atomos/".to_owned()))
            .collect();
        assert_eq!(packaged, shipped);
    }

    /// Verifies: REQ-CI-784. Technique: equivalence classes of a checkout
    /// (its table there, not there). Oracle: the table's rows of the set
    /// `tested`, as `set::tested` reads them, and no release set; the table
    /// named where it is not there.
    #[test]
    fn with_tested_the_programs_a_machine_s_test_alone_runs_are_chosen_from_the_table() {
        let request = Request {
            tested: true,
            ..Request::default()
        };
        let table = std::fs::read_to_string(checkout().join(set::TABLE)).expect("the table");
        let tested = set::tested(&table).expect("its rows");
        assert!(!tested.is_empty(), "the checkout's table names some");
        let expected = Chosen {
            set: Vec::new(),
            tested,
        };
        let read = chosen(checkout(), &request);
        assert!(
            matches!(&read, Ok(chosen) if *chosen == expected),
            "{read:?}"
        );
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(scratch.path().join("crates/atomos-programs")).expect("made");
        let unread = chosen(scratch.path(), &request).expect_err("no table");
        assert!(
            matches!(
                &unread,
                Error::Set(set::Unread::File(why)) if *why == format!("{} is not there", set::TABLE)
            ),
            "{unread:?}"
        );
    }

    /// Requirement: the one command every hint names is this task's command
    /// line (decision 0318). Technique: the constant read by the task's own
    /// reader. Oracle: a build with nothing asked besides.
    #[test]
    fn the_command_every_hint_names_is_this_task() {
        let typed: Vec<&str> = atomos_programs::BUILT_BY.split(' ').collect();
        let [cargo, xtask, rest @ ..] = typed.as_slice() else {
            panic!("cargo xtask <task> ...: {typed:?}");
        };
        assert_eq!((*cargo, *xtask), ("cargo", "xtask"));
        assert_eq!(rest, ["build", "programs"]);
        assert_eq!(
            read(rest).map_err(|error| error.refusal),
            Ok(Request::default())
        );
    }

    /// Requirement: `build programs` takes each option of a build, in any
    /// order, and no `--list`: the shell's steps read the
    /// set's file (the coordinator's ruling, 2026-12-25). Technique:
    /// equivalence classes and boundaries. Oracle: the grammar of
    /// `docs/cli/standard.md` (decision 0285) as the statics declare it,
    /// and a refusal at the usage status, 3.
    #[test]
    fn its_words_are_each_option_of_a_build_once() {
        assert_eq!(
            read(&["build", "programs"]).map_err(|error| error.refusal),
            Ok(Request::default())
        );
        assert_eq!(
            read(&[
                "build",
                "programs",
                "--messages",
                "/m",
                "--tested",
                "--unchanged",
                "--target=/t",
                "--measured"
            ])
            .map_err(|error| error.refusal),
            Ok(Request {
                measured: true,
                unchanged: true,
                tested: true,
                target: Some(PathBuf::from("/t")),
                messages: Some(PathBuf::from("/m")),
            })
        );
        // A flag given again is taken once, its last argument the one
        // (GNU's way, as every flag of the tree).
        assert_eq!(
            read(&[
                "build",
                "programs",
                "--measured",
                "--measured",
                "--target",
                "/a",
                "--target",
                "/b"
            ])
            .map_err(|error| error.refusal),
            Ok(Request {
                measured: true,
                target: Some(PathBuf::from("/b")),
                ..Request::default()
            })
        );
        for refused in [
            &["--list"][..],
            &["--target"],
            &["--messages"],
            &["--release", "/r"],
            &["programs"],
        ] {
            let words = [&["build", "programs"][..], refused].concat();
            let error = read(&words).expect_err("refused");
            assert_eq!(error.status, crate::task::USAGE, "{refused:?}");
        }
    }

    /// Requirement: one cargo build a profile, `release` first, each
    /// package once, in the order the set names it. Technique: a set of
    /// three profiles with a package named twice. Oracle: specification.
    #[test]
    fn the_set_is_built_one_profile_at_a_time_release_first() {
        let built = [
            ("c", "unwinding"),
            ("a", RELEASE),
            ("b", "aborting"),
            ("d", RELEASE),
            ("a", RELEASE),
            ("e", "unwinding"),
        ];
        assert_eq!(
            profiles(built),
            vec![
                (RELEASE, vec!["a", "d"]),
                ("aborting", vec!["b"]),
                ("unwinding", vec!["c", "e"]),
            ]
        );
        let set = the_set();
        let real = profiles(super::packaged(&set));
        assert_eq!(real.first().map(|(profile, _)| *profile), Some(RELEASE));
        let built: usize = real.iter().map(|(_, packages)| packages.len()).sum();
        assert_eq!(
            built,
            set::packages(&set).len(),
            "every program's package, once"
        );
    }

    /// Requirement: the neutral paths are read as the engine's build script
    /// reads them, and refused where it refuses them. Technique: the
    /// repository's file, and each kind of malformed line. Oracle: the
    /// file's own rule.
    #[test]
    fn the_neutral_paths_are_read_and_a_malformed_line_refused() {
        assert!(NEUTRAL.ends_with(PLACES), "the file named twice alike");
        let text = std::fs::read_to_string(NEUTRAL).expect("the file");
        assert_eq!(
            read_places(&text),
            Ok(Places {
                checkout: "/atomos".to_owned(),
                cargo_home: "/cargo".to_owned(),
                rustup_home: "/rustup".to_owned(),
            })
        );
        let whole = "checkout /a\ncargo-home /c\nrustup-home /r\n";
        for (text, refused) in [
            (
                format!("{whole}checkout\n"),
                Misplaced::Unplaced("checkout".to_owned()),
            ),
            (
                format!("checkout a\n{whole}"),
                Misplaced::Unplaced("checkout a".to_owned()),
            ),
            (
                format!("checkout /A\n{whole}"),
                Misplaced::Unplaced("checkout /A".to_owned()),
            ),
            (
                format!("{whole}home /h\n"),
                Misplaced::Unknown("home".to_owned()),
            ),
            (
                format!("{whole}cargo-home /d\n"),
                Misplaced::Twice("cargo-home /d".to_owned()),
            ),
            (
                "# none\n\ncheckout /a\ncargo-home /c\n".to_owned(),
                Misplaced::Unnamed,
            ),
        ] {
            assert_eq!(read_places(&text), Err(refused), "{text}");
        }
    }

    /// Requirement: every build states the revision and, unless it is for
    /// measuring, writes the machine's paths as neutral ones, the standard
    /// library's last, a directory of crates.io's crates as crates.io's
    /// place in the neutral home, each a TOML string cargo reads back as
    /// written. Technique: a statement and paths with a quote and a
    /// backslash; a home with and without a directory of crates. Oracle:
    /// cargo's `--config` grammar, TOML's basic strings, and the path
    /// cargo 1.85 and later unpack crates.io's crates at (the decision 1
    /// (a) on the second review of releasesetonce).
    #[test]
    fn a_build_states_the_revision_and_writes_the_machine_s_paths_as_neutral_ones() {
        let stated = vec![
            ("ATOMOS_COMMIT".to_owned(), "ab-dirty".to_owned()),
            ("ATOMOS_COMMIT_DATE".to_owned(), "2026-12-24".to_owned()),
        ];
        let remaps = Remaps {
            checkout: PathBuf::from("/home/a \"b\"/atomos"),
            cargo_home: PathBuf::from("/home/c\\d"),
            crates: None,
            rustup_home: PathBuf::from("/home/r"),
            sysroot: PathBuf::from("/home/r/toolchains/x"),
            compiler: "0123".to_owned(),
            neutral: Places {
                checkout: "/atomos".to_owned(),
                cargo_home: "/cargo".to_owned(),
                rustup_home: "/rustup".to_owned(),
            },
        };
        assert_eq!(
            configured(&stated, None),
            [
                "--config",
                "env.ATOMOS_COMMIT=\"ab-dirty\"",
                "--config",
                "env.ATOMOS_COMMIT_DATE=\"2026-12-24\""
            ]
        );
        let written = configured(&stated, Some(&remaps));
        assert_eq!(written[..4], configured(&stated, None)[..]);
        assert_eq!(written[4], "--config");
        let flags = written[5]
            .strip_prefix(&format!("target.{PLATFORM}.rustflags="))
            .expect("the platform's flags");
        // The oracle is the reader Cargo reads a `--config` value with, the
        // toml crate itself: no reading of the workspace's, which a fault
        // shared with the writer could pass.
        let read: toml::Table = format!("flags = {flags}").parse().expect("TOML");
        assert_eq!(
            read["flags"],
            toml::Value::Array(
                [
                    "--remap-path-prefix=/home/a \"b\"/atomos=/atomos",
                    "--remap-path-prefix=/home/c\\d=/cargo",
                    "--remap-path-prefix=/home/r=/rustup",
                    "--remap-path-prefix=/home/r/toolchains/x/lib/rustlib/src/rust=/rustc/0123",
                ]
                .map(|flag| toml::Value::String(flag.to_owned()))
                .to_vec()
            )
        );
        assert_eq!(written.len(), 6);
        // A home that reads crates.io's crates from a directory writes it
        // as crates.io's place in the neutral home, after the home itself
        // and before rustup's.
        let stored = Remaps {
            crates: Some(PathBuf::from("/srv/work/crates")),
            ..remaps.clone()
        };
        assert_eq!(
            stored.flags(),
            [
                "--remap-path-prefix=/home/a \"b\"/atomos=/atomos",
                "--remap-path-prefix=/home/c\\d=/cargo",
                "--remap-path-prefix=/srv/work/crates=/cargo/registry/src/index.crates.io-1949cf8c6b5b557f",
                "--remap-path-prefix=/home/r=/rustup",
                "--remap-path-prefix=/home/r/toolchains/x/lib/rustlib/src/rust=/rustc/0123",
            ]
        );
        assert_eq!(
            super::toml_string("a\u{1}b"),
            "\"a\\u0001b\"",
            "a control character escaped"
        );
    }

    /// Requirement: what cargo compiled anew is read from its messages:
    /// an artefact not fresh, by its target's name, each once; a fresh one,
    /// another message and a blank line are nothing; a line that is no JSON
    /// is refused. Technique: equivalence classes. Oracle: cargo's JSON
    /// messages' fields.
    #[test]
    fn what_cargo_compiled_anew_is_read_from_its_messages() {
        let artefact = |name: &str, fresh: bool| {
            format!(
                "{{\"reason\":\"compiler-artifact\",\"fresh\":{fresh},\
                 \"target\":{{\"name\":\"{name}\"}}}}"
            )
        };
        let messages = [
            artefact("zeta", false),
            artefact("alpha", true),
            artefact("beta", false),
            artefact("zeta", false),
            "{\"reason\":\"build-finished\",\"success\":true}".to_owned(),
            String::new(),
        ]
        .join("\n");
        assert_eq!(anew(&messages).expect("read"), ["beta", "zeta"]);
        assert!(matches!(anew("not json"), Err(Error::Message { .. })));
    }

    /// Requirement: the Desktop's tree is laid anew -- what an earlier run
    /// laid goes first --, its schemas compiled in the one directory of it
    /// that holds some and made readable by all, where the Desktop carries
    /// schemas; a tree that holds them in no directory where it carries
    /// some, or holds some where it carries none, or holds them in two, is
    /// refused; where a step fails, nothing of the tree is left and the step
    /// is named. Technique: the tool and the compiler stood in for by
    /// programs that do what each does, and fail. Oracle: specification.
    #[test]
    fn the_desktop_s_tree_is_laid_anew_and_nothing_of_it_is_left_where_a_step_fails() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let into = scratch.path().join("desktop");
        let schemas = into.join("usr/share/schemas");
        let others = into.join("usr/local/schemas");
        std::fs::create_dir_all(into.join("earlier")).expect("an earlier run's tree");
        // A tool that lays the tree, with a schema in each directory named.
        let tool = |name: &str, holding: &[&Path]| {
            let path = scratch.path().join(name);
            let mut script = format!(
                "#!/bin/sh\nmkdir -p '{0}/usr/bin'\nln -s '{0}/usr' '{0}/linked'\n",
                into.display()
            );
            for directory in holding {
                writeln!(
                    script,
                    "mkdir -p '{0}'\n: >'{0}/a{SCHEMA_SUFFIX}'",
                    directory.display()
                )
                .expect("written");
            }
            atomos_testkit::executable::write(&path, script, 0o755);
            Program::new(path)
        };
        let compiled = scratch.path().join("compiler");
        atomos_testkit::executable::write(
            &compiled,
            "#!/bin/sh\numask 077\n: >\"$3/gschemas.compiled\"\n",
            0o755,
        );
        let output = Output::kept(false).0;
        let stood_in = |directory: &Path| {
            Program::new(&compiled)
                .arg("--targetdir")
                .arg(directory)
                .arg(directory)
        };
        let one = tool("one", &[&schemas]);
        gathered(&into, &one, (&stood_in, true), &output).expect("laid");
        assert!(!into.join("earlier").exists(), "an earlier run's tree goes");
        assert_eq!(
            super::schema_directories(&into).expect("read"),
            std::slice::from_ref(&schemas),
            "the one directory that holds a schema, its link not followed"
        );
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(schemas.join("gschemas.compiled"))
                .expect("compiled")
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o644);
        assert!(!into.join("usr/bin/gschemas.compiled").exists());

        let none = tool("none", &[]);
        gathered(&into, &none, (&stood_in, false), &output).expect("laid without schemas");
        assert!(into.join("usr/bin").is_dir());
        let two = tool("two", &[&schemas, &others]);
        for (laying, carried, found) in [
            (&none, true, vec![]),
            (&one, false, vec![schemas.clone()]),
            (&two, true, vec![others.clone(), schemas.clone()]),
        ] {
            let refused = gathered(&into, laying, (&stood_in, carried), &output)
                .expect_err("schemas where they are not carried, or not in one place");
            assert!(
                matches!(&refused, Error::Unschemed { found: was, .. } if *was == found),
                "{refused:?}"
            );
            assert!(!into.exists(), "what the tool laid goes");
        }

        let failing = |_: &Path| Program::new("false");
        let refused =
            gathered(&into, &one, (&failing, true), &output).expect_err("the compiler failed");
        assert!(
            matches!(&refused, Error::Failed { program, status: 1 } if program == "false"),
            "{refused:?}"
        );
        assert!(!into.exists(), "what the tool laid goes");

        let quiet = |_: &Path| Program::new("true");
        let unlaid = gathered(&into, &one, (&quiet, true), &output).expect_err("no schemas' file");
        assert!(matches!(unlaid, Error::Unlaid { .. }), "{unlaid:?}");
        assert!(!into.exists());

        let nothing = gathered(&into, &Program::new("true"), (&quiet, false), &output)
            .expect_err("no tree laid");
        assert!(matches!(nothing, Error::Unlaid { .. }), "{nothing:?}");

        std::fs::write(&into, "a file where the tree goes").expect("written");
        let unemptied =
            gathered(&into, &none, (&quiet, false), &output).expect_err("not a directory");
        assert!(
            matches!(unemptied, Error::Unremoved { .. }),
            "{unemptied:?}"
        );
        assert!(into.is_file(), "nothing laid over it");

        assert_eq!(
            compiler(Path::new("/t/schemas")).said(),
            "glib-compile-schemas --strict --targetdir /t/schemas /t/schemas"
        );
    }

    /// Verifies: REQ-CI-6190. Technique: scenario, fault-injection. Oracle: specification.
    ///
    /// The Manual is laid anew -- what an earlier run laid goes first --,
    /// its diagrams drawn before its pages are built, without the hidden
    /// files a build leaves; where a step fails, where the build leaves no
    /// first page or a hidden file cannot be taken away, nothing of it is
    /// left and what failed is said: the drawing and the build stood in for
    /// by programs that do what each does, and fail.
    #[test]
    fn the_manual_is_laid_anew_after_its_diagrams_and_nothing_of_it_is_left_where_a_step_fails() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let into = scratch.path().join("manual");
        let order = scratch.path().join("order");
        std::fs::create_dir_all(into.join("earlier")).expect("an earlier run's manual");
        let program = |name: &str, script: &str| {
            let path = scratch.path().join(name);
            atomos_testkit::executable::write(
                &path,
                format!("#!/bin/sh\necho {name} >>'{}'\n{script}", order.display()),
                0o755,
            );
            Program::new(path)
        };
        let drawing = program("drawing", "");
        let pages = |name: &str, laid: &[&str]| {
            let mut script = format!("mkdir -p '{}'\n", into.display());
            for file in laid {
                writeln!(script, ": >'{}/{file}'", into.display()).expect("written");
            }
            program(name, &script)
        };
        let whole = pages(
            "pages",
            &[super::INDEX, ".nojekyll", ".atomos-manual-build"],
        );
        let output = Output::kept(false).0;
        super::manual_laid(&into, (&drawing, &whole), &output).expect("laid");
        assert_eq!(
            std::fs::read_to_string(&order).expect("noted"),
            "drawing\npages\n",
            "the diagrams first"
        );
        let mut there: Vec<String> = std::fs::read_dir(&into)
            .expect("laid")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        there.sort();
        assert_eq!(
            there,
            [super::INDEX],
            "an earlier run's and the hidden files gone"
        );

        let failing = program("failing", "exit 3\n");
        let unindexed = pages("unindexed", &["page.html"]);
        for (drawn, built, failed) in [
            (&failing, &whole, "failing"),
            (&drawing, &failing, "failing"),
        ] {
            let refused =
                super::manual_laid(&into, (drawn, built), &output).expect_err("a step failed");
            assert!(
                matches!(&refused, Error::Failed { program, status: 3 } if program.ends_with(failed)),
                "{refused:?}"
            );
            assert!(!into.exists(), "nothing of it left");
        }
        let refused =
            super::manual_laid(&into, (&drawing, &unindexed), &output).expect_err("no index");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the atomos Manual's build ended without its index.html in {}",
                into.display()
            )
        );
        assert!(!into.exists(), "what the build laid goes");

        let hidden = program(
            "hidden",
            &format!(
                "mkdir -p '{0}/.nojekyll'\n: >'{0}/.nojekyll/kept'\n: >'{0}/{1}'\n",
                into.display(),
                super::INDEX
            ),
        );
        let refused =
            super::manual_laid(&into, (&drawing, &hidden), &output).expect_err("not a file");
        assert!(
            matches!(&refused, Error::Unremoved { path, .. } if *path == into.join(".nojekyll")),
            "{refused:?}"
        );
        assert!(!into.exists());

        std::fs::write(&into, "a file where the manual goes").expect("written");
        let unemptied =
            super::manual_laid(&into, (&drawing, &whole), &output).expect_err("not a directory");
        assert!(
            matches!(unemptied, Error::Unremoved { .. }),
            "{unemptied:?}"
        );
        assert!(into.is_file(), "nothing laid over it");
    }

    /// Requirement: the target directory is cargo's own answer. Technique:
    /// one named to cargo, in a workspace of the test's own. Oracle: the
    /// name.
    #[test]
    fn the_target_directory_is_cargo_s_own_answer() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        stand_in(&root, "fn main() {}\n");
        let asked = Program::cargo()
            .current_dir(&root)
            .env("CARGO_TARGET_DIR", scratch.path());
        assert_eq!(target_directory(&asked).expect("answered"), scratch.path());
        let failing = Program::cargo().current_dir(scratch.path());
        assert!(matches!(
            target_directory(&failing),
            Err(Error::Failed { .. })
        ));
        assert!(matches!(
            target_of(scratch.path(), None),
            Err(Error::Failed { .. })
        ));
        for (answer, refused) in [("not json", "Message"), ("{}", "Unanswered")] {
            let stood_in = scratch.path().join(refused);
            atomos_testkit::executable::write(
                &stood_in,
                format!("#!/bin/sh\necho '{answer}'\n"),
                0o755,
            );
            let said = target_directory(&Program::new(&stood_in)).expect_err("refused");
            assert!(
                matches!(
                    (&said, refused),
                    (Error::Message { .. }, "Message") | (Error::Unanswered { .. }, "Unanswered")
                ),
                "{said:?}"
            );
        }
        assert_eq!(
            target_of(scratch.path(), Some(Path::new("relative"))).expect("made absolute"),
            std::env::current_dir()
                .expect("the test's directory")
                .join("relative")
        );
        assert_eq!(
            target_of(scratch.path(), Some(scratch.path())).expect("absolute"),
            scratch.path()
        );
        assert!(matches!(
            target_of(scratch.path(), Some(Path::new(""))),
            Err(Error::Unread { .. })
        ));
    }

    /// A workspace of the test's own, at `root`: one program whose source
    /// is `main`, a stand-in for the tool that lays the Desktop's tree --
    /// an empty one -- and builds the Manual -- its first page and the
    /// hidden files a build leaves --, one for the drawing of the diagrams
    /// into the target directory it is handed, the lock, the neutral paths
    /// and a release profile that keeps the paths it was built at.
    fn stand_in(root: &Path, main: &str) {
        let tool = RELEASE_TOOL;
        let package = |name: &str, source: &str| {
            let directory = root.join("crates").join(name);
            std::fs::create_dir_all(directory.join("src")).expect("its directory");
            std::fs::write(
                directory.join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
            )
            .expect("the package");
            std::fs::write(directory.join("src/main.rs"), source).expect("its source");
        };
        package("stand-in", main);
        package(
            tool,
            "fn main() {\n    let words: Vec<String> = std::env::args().collect();\n    \
             std::fs::create_dir_all(format!(\"{}/usr/bin\", words[4])).expect(\"laid\");\n    \
             if words[2] == \"manual\" {\n        \
             for page in [\"index.html\", \".nojekyll\", \".atomos-manual-build\"] {\n            \
             std::fs::write(format!(\"{}/{page}\", words[4]), \"\").expect(\"built\");\n        \
             }\n    }\n}\n",
        );
        std::fs::create_dir_all(root.join("ci")).expect("its scripts' directory");
        atomos_testkit::executable::write(
            root.join(super::DIAGRAMS),
            "#!/bin/sh\nmkdir -p \"$1/manual/diagrams\"\n",
            0o755,
        );
        std::fs::create_dir_all(root.join("crates/atomos-engine/data")).expect("its data");
        std::fs::write(
            root.join("Cargo.toml"),
            format!(
                "[workspace]\nmembers = [\"crates/stand-in\", \"crates/{tool}\"]\n\
                 resolver = \"3\"\n\n\
                 [profile.release]\ndebug = \"line-tables-only\"\nstrip = \"none\"\n"
            ),
        )
        .expect("the workspace");
        std::fs::write(
            root.join("Cargo.lock"),
            format!(
                "version = 4\n\n[[package]]\nname = \"{tool}\"\nversion = \"0.1.0\"\n\n\
                 [[package]]\nname = \"stand-in\"\nversion = \"0.1.0\"\n"
            ),
        )
        .expect("the lock");
        std::fs::copy(NEUTRAL, root.join(PLACES)).expect("the neutral paths");
    }

    /// No key, as a checkout that is no repository has none.
    fn unkeyed(
        _: &Path,
        _: store::Part,
        _: &[(String, String)],
    ) -> (Result<store::Key, store::Error>, Option<String>) {
        (Err(store::Error::Nothing), None)
    }

    /// A tests' store, and its unit, that are not there.
    fn nowhere_in(scratch: &Path) -> store::Places {
        store::Places {
            store: scratch.join("no store"),
            at: scratch.join("no socket"),
            tier: None,
            owner: None,
            within: (
                std::time::Duration::ZERO,
                std::time::Duration::ZERO,
                std::time::Duration::ZERO,
            ),
        }
    }

    /// Whether `bytes` hold `text`.
    fn holds(bytes: &[u8], text: &str) -> bool {
        bytes
            .windows(text.len())
            .any(|window| window == text.as_bytes())
    }

    /// Requirement: the set is built with the release's arguments: the
    /// machine's paths written as the neutral ones, or kept for measuring;
    /// asked again, cargo compiles nothing, and `--unchanged` holds; a
    /// change compiled anew is refused under `--unchanged`, named; cargo's
    /// messages kept where asked; a build that fails is said. Technique:
    /// scenario on a workspace of the test's own. Oracle: the program's
    /// bytes, cargo's own answer.
    #[test]
    fn a_set_is_built_as_a_release_builds_it_and_asked_again_compiles_nothing() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        let target = scratch.path().join("target");
        let messages = scratch.path().join("messages.json");
        stand_in(&root, "fn main() {\n    println!(\"{}\", file!());\n}\n");
        let set = [member("stand-in", RELEASE, Kind::Beside)];
        let stated = [("ATOMOS_STAND_IN".to_owned(), "stated".to_owned())];
        let remaps = remaps(&root).expect("the machine's paths");
        assert_eq!(remaps.checkout, root);
        let neutral = configured(&stated, Some(&remaps));
        let output = Output::kept(false).0;
        let asked = |configured: &[String], unchanged, messages: Option<&Path>| {
            build(
                &Asked {
                    root: &root,
                    set: &set,
                    tested: &[],
                    configured,
                    target: &target,
                    unchanged,
                    messages,
                    // Measuring is told by the flags: none written.
                    measured: configured.len() == stated.len() * 2,
                },
                &output,
            )
        };
        let program = target.join("release/stand-in");

        asked(&neutral, false, Some(&messages)).expect("built");
        let bytes = std::fs::read(&program).expect("the program");
        assert!(holds(&bytes, "/atomos\0"), "the neutral checkout");
        assert!(
            !holds(&bytes, &root.display().to_string()),
            "no path of the machine's checkout"
        );
        let kept = std::fs::read_to_string(&messages).expect("the messages");
        assert_eq!(anew(&kept).expect("cargo's"), ["stand-in"]);

        asked(&neutral, true, Some(&messages)).expect("nothing compiled anew");
        assert_eq!(
            std::fs::read(&program).expect("the program"),
            bytes,
            "the same bytes"
        );
        let kept = std::fs::read_to_string(&messages).expect("the messages");
        assert_eq!(
            kept.lines()
                .filter(|line| line.contains("\"fresh\":true"))
                .count(),
            1
        );

        // The programs a machine's test alone runs, built the same way in a
        // build of their own: the stand-in as such, built already.
        build(
            &Asked {
                root: &root,
                set: &[],
                tested: &[("stand-in".to_owned(), RELEASE.to_owned())],
                configured: &neutral,
                target: &target,
                unchanged: true,
                messages: None,
                measured: false,
            },
            &output,
        )
        .expect("the tested programs, nothing compiled anew");

        std::fs::write(
            root.join("crates/stand-in/src/main.rs"),
            "fn main() {\n    println!(\"changed {}\", file!());\n}\n",
        )
        .expect("a change");
        let refused = asked(&neutral, true, None).expect_err("compiled anew");
        assert!(
            matches!(&refused, Error::Anew { names } if names == &["stand-in"]),
            "{refused:?}"
        );

        let measured = configured(&stated, None);
        asked(&measured, false, None).expect("built for measuring");
        let bytes = std::fs::read(&program).expect("the program");
        assert!(
            holds(&bytes, &root.display().to_string()),
            "the checkout's own paths, for the report"
        );

        std::fs::write(root.join("crates/stand-in/src/main.rs"), "fn main() {").expect("broken");
        let failed = asked(&measured, false, None).expect_err("no build");
        assert!(matches!(failed, Error::Failed { .. }), "{failed:?}");
        let unkept = asked(&measured, false, Some(scratch.path())).expect_err("a directory");
        assert!(matches!(unkept, Error::Unkept { .. }), "{unkept:?}");
        // A file that takes no write: cargo's messages of the failed build
        // cannot be kept, which is said first.
        let full = asked(&measured, false, Some(Path::new("/dev/full"))).expect_err("full");
        assert!(matches!(full, Error::Unkept { .. }), "{full:?}");
    }

    /// Verifies: REQ-CI-6254. Technique: equivalence -- one workspace's
    /// files at two paths of different lengths, each built as a release
    /// builds it into the target directory beneath it, as every block
    /// builds. Oracle: the program's bytes: the checkout's path, which the
    /// build writes as a neutral one, is no part of the tests' store's key.
    #[test]
    fn a_set_built_at_two_paths_is_the_same_bytes() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let source = "fn main() {\n    println!(\"{}\", file!());\n}\n";
        let set = [member("stand-in", RELEASE, Kind::Beside)];
        let stated = [("ATOMOS_STAND_IN".to_owned(), "stated".to_owned())];
        let output = Output::kept(false).0;
        let mut built = Vec::new();
        for checkout in ["one/checkout", "two/a/longer/checkout"] {
            let root = scratch.path().join(checkout);
            stand_in(&root, source);
            let target = root.join("target");
            let configured = configured(&stated, Some(&remaps(&root).expect("its paths")));
            build(
                &Asked {
                    root: &root,
                    set: &set,
                    tested: &[],
                    configured: &configured,
                    target: &target,
                    unchanged: false,
                    messages: None,
                    measured: false,
                },
                &output,
            )
            .expect("built");
            built.push(std::fs::read(target.join("release/stand-in")).expect("the program"));
        }
        assert_eq!(built[0], built[1], "the same bytes at both paths");
    }

    /// Verifies: REQ-CI-6190. Technique: scenario. Oracle: specification.
    ///
    /// `build programs` builds the set into the target directory asked,
    /// the Desktop's tree and the Manual with it -- its diagrams drawn into
    /// that target directory, its first page laid and no hidden file of its
    /// build left -- and succeeds; where the revision cannot be stated it
    /// fails, and where a signal ended a step, its status is `128 + n`: a
    /// workspace of the test's own, the revision stood in for, held to the
    /// tree and the manual laid and the status.
    #[test]
    fn its_status_is_the_build_s_and_a_signal_s_number_above_128() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        stand_in(&root, "fn main() {}\n");
        let set = Chosen {
            set: vec![
                member(RELEASE_TOOL, RELEASE, Kind::ReleaseTool),
                member("stand-in", RELEASE, Kind::Desktop),
            ],
            tested: Vec::new(),
        };
        let tool = Chosen {
            set: set.set[..1].to_vec(),
            tested: Vec::new(),
        };
        let output = Output::kept(false).0;
        let nowhere = nowhere_in(scratch.path());
        let stated = |_: &Path| -> Result<Vec<(String, String)>, Error> {
            Ok(vec![("ATOMOS_STAND_IN".to_owned(), "stated".to_owned())])
        };
        // Asked by name: cargo's own answer is the caller's, which a run
        // under a CARGO_TARGET_DIR of its own would name.
        let target = scratch.path().join("target");
        let request = Request {
            target: Some(target.clone()),
            ..Request::default()
        };
        assert_eq!(
            main(
                &output,
                &root,
                (&set, &request),
                (&stated, &unkeyed),
                &nowhere
            ),
            ExitCode::SUCCESS
        );
        assert!(
            target.join(RELEASE).join(DESKTOP).join("usr/bin").is_dir(),
            "the tree laid"
        );
        assert!(
            target.join("manual/diagrams").is_dir(),
            "the diagrams drawn"
        );
        let manual = target.join(RELEASE).join(MANUAL);
        assert!(manual.join(super::INDEX).is_file(), "the manual laid");
        for hidden in super::UNSHIPPED {
            assert!(!manual.join(hidden).exists(), "{hidden}");
        }
        assert!(target.join("release/stand-in").is_file());
        let measured = Request {
            measured: true,
            ..request.clone()
        };
        // The tool alone: built for measuring, it is not started, as a run
        // that measures would count it.
        assert_eq!(
            main(
                &output,
                &root,
                (&tool, &measured),
                (&stated, &unkeyed),
                &nowhere
            ),
            ExitCode::SUCCESS,
            "built for measuring"
        );

        // The stand-in checkout has no `ci/revision.py` to state it.
        assert!(matches!(
            super::stated(&root),
            Err(Error::Unstated(why)) if matches!(*why, crate::task::Error::Unstated { .. })
        ));
        assert_eq!(
            main(
                &output,
                &root,
                (&set, &request),
                (&super::stated, &unkeyed),
                &nowhere
            ),
            ExitCode::FAILURE
        );
        let interrupted = |_: &Path| -> Result<Vec<(String, String)>, Error> {
            Err(Error::Program(supervision::Error::Interrupted {
                program: "cargo build".to_owned(),
                signal: 15,
            }))
        };
        assert_eq!(
            main(
                &output,
                &root,
                (&set, &request),
                (&interrupted, &unkeyed),
                &nowhere
            ),
            ExitCode::from(143)
        );
    }

    /// The set of the tests' runs: the release's tool and the Desktop's
    /// stand-in.
    fn tool_and_stand_in() -> Chosen {
        Chosen {
            set: vec![
                member(RELEASE_TOOL, RELEASE, Kind::ReleaseTool),
                member("stand-in", RELEASE, Kind::Desktop),
            ],
            tested: Vec::new(),
        }
    }

    /// The bytes of the stand-in the store's entry holds.
    const STORED_STAND_IN: &[u8] = b"the stand-in, as the store's unit built it";

    /// A store of the test's in `scratch` holding one key's entry, of the
    /// Desktop's stand-in alone, as its unit writes it: the key, and the
    /// store's places, this account its owner.
    fn stored_entry(scratch: &Path) -> (store::Key, store::Places) {
        let key = store::Key {
            part: store::Part::Set,
            tree: "ab".repeat(20),
            stated: Vec::new(),
            compiler: Vec::new(),
            cargo: "cargo".to_owned(),
            crates: "crates.io".to_owned(),
            sysroot: Vec::new(),
            tools: Vec::new(),
        };
        let places = store::Places {
            store: scratch.join("store"),
            owner: Some(std::os::unix::fs::MetadataExt::uid(
                &std::fs::metadata("/proc/self").expect("this process"),
            )),
            ..nowhere_in(scratch)
        };
        let entry = places.store.join(key.name());
        std::fs::create_dir_all(&entry).expect("the entry's directory");
        for made in [&places.store, &entry] {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test's store, opened as the store's account makes it"
            )]
            std::fs::set_permissions(made, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .expect("as the store's account makes it");
        }
        let built = scratch.join("built/target");
        let program = built.join("release/stand-in");
        std::fs::create_dir_all(program.parent().expect("its profile's")).expect("made");
        std::fs::write(&program, STORED_STAND_IN).expect("built");
        store::written(
            &key,
            &[store::Executable {
                path: program,
                fresh: false,
            }],
            &store::Build {
                checkout: scratch.join("built").as_path(),
                target: &built,
                tools: &[],
            },
            &entry,
        )
        .expect("the entry");
        (key, places)
    }

    /// The key stated as `key`, of a named commit.
    fn keyed_as(key: store::Key) -> Box<super::Keying> {
        Box::new(move |_, _, _| (Ok(key.clone()), Some("cd".repeat(20))))
    }

    /// The revision a stand-in checkout's run states.
    fn stated_stand_in() -> Box<super::Stating> {
        Box::new(|_| Ok(vec![("ATOMOS_STAND_IN".to_owned(), "stated".to_owned())]))
    }

    /// Verifies: REQ-CI-6254. Technique: scenario on a workspace of the
    /// test's own and a store holding its key's entry, of the Desktop's
    /// program alone. Oracle: the two-path build of 2e09ef8e6bc, where the
    /// release's tool alone held its checkout's path: the program is the
    /// entry's bytes, the tool cargo's own build in the run's checkout, and
    /// the Manual laid by it.
    #[test]
    fn a_run_that_takes_the_set_builds_the_release_s_tool_itself() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        stand_in(&root, "fn main() {}\n");
        let set = tool_and_stand_in();
        let (key, places) = stored_entry(scratch.path());
        let target = scratch.path().join("target");
        let request = Request {
            target: Some(target.clone()),
            ..Request::default()
        };
        let (output, said) = Output::kept(false);
        assert_eq!(
            main(
                &output,
                &root,
                (&set, &request),
                (&*stated_stand_in(), &*keyed_as(key.clone())),
                &places
            ),
            ExitCode::SUCCESS
        );
        assert!(
            said.status()
                .contains(&format!("release: taken {}", key.name())),
            "{}",
            said.status()
        );
        assert_eq!(
            std::fs::read(target.join("release/stand-in")).expect("taken"),
            STORED_STAND_IN,
            "the entry's program, not built"
        );
        assert!(
            target.join(RELEASE).join(RELEASE_TOOL).is_file(),
            "the tool built by the run"
        );
        assert!(
            target
                .join(RELEASE)
                .join(MANUAL)
                .join(super::INDEX)
                .is_file(),
            "the manual laid by it"
        );
        // `--unchanged` after the take: held to the entry's sums, as taken;
        // one byte changed, refused.
        let unchanged = Request {
            unchanged: true,
            ..request.clone()
        };
        let again = |keyed: &super::Keying, target: &Path| {
            let (output, said) = Output::kept(false);
            let status = main(
                &output,
                &root,
                (
                    &set,
                    &Request {
                        target: Some(target.to_path_buf()),
                        ..unchanged.clone()
                    },
                ),
                (&*stated_stand_in(), keyed),
                &places,
            );
            (status, said.status())
        };
        let (status, said) = again(&*keyed_as(key.clone()), &target);
        assert_eq!(status, ExitCode::SUCCESS, "{said}");
        assert!(
            said.contains(&format!("release: unchanged {}, as taken", key.name())),
            "{said}"
        );
        let laid = target.join("release/stand-in");
        std::fs::remove_file(&laid).expect("removed");
        std::fs::write(&laid, b"another program").expect("changed");
        let (status, said) = again(&*keyed_as(key.clone()), &target);
        assert_eq!(status, ExitCode::FAILURE, "{said}");
        // No key, and the set the run's own build: cargo's word alone.
        let own = scratch.path().join("own");
        let (output, said) = Output::kept(false);
        let built = Request {
            target: Some(own.clone()),
            ..request.clone()
        };
        let status = main(
            &output,
            &root,
            (&set, &built),
            (&*stated_stand_in(), &unkeyed),
            &places,
        );
        assert_eq!(status, ExitCode::SUCCESS, "{}", said.status());
        let (status, said) = again(&unkeyed, &own);
        assert_eq!(status, ExitCode::SUCCESS, "{said}");
        assert!(said.contains("as cargo compiled nothing anew"), "{said}");
    }

    /// Verifies: REQ-CI-6256. Technique: scenario on a workspace of the
    /// test's own, its revision a stand-in's. Oracle: specification -- what
    /// the store's unit builds an entry of is the set compiled as a release
    /// compiles it, cargo's messages kept, the Manual not laid.
    #[test]
    fn the_store_s_build_compiles_the_set_alone_and_keeps_cargo_s_messages() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        stand_in(&root, "fn main() {}\n");
        std::fs::write(
            root.join("ci/revision.py"),
            "print('ATOMOS_COMMIT=0123abc')\nprint('ATOMOS_COMMIT_DATE=2026-12-31')\n",
        )
        .expect("a stand-in");
        let target = scratch.path().join("target");
        let messages = scratch.path().join("messages");
        let chosen = Chosen {
            set: vec![member("stand-in", RELEASE, Kind::Beside)],
            tested: Vec::new(),
        };
        super::compiled(
            &root,
            &chosen,
            &target,
            Some(&messages),
            &Output::kept(false).0,
        )
        .expect("compiled");
        assert!(target.join("release/stand-in").is_file());
        assert!(
            !target.join(RELEASE).join(MANUAL).exists(),
            "no Manual laid"
        );
        assert!(
            std::fs::read_to_string(&messages)
                .expect("kept")
                .contains("compiler-artifact")
        );
        // A set without the release's tools: none to build beside it.
        super::tools_built(
            &Asked {
                root: &root,
                set: &chosen.set,
                tested: &[],
                configured: &[],
                target: &target,
                unchanged: false,
                messages: None,
                measured: false,
            },
            &Output::kept(false).0,
        )
        .expect("nothing to build");
        assert!(!target.join(RELEASE).join(RELEASE_TOOL).exists());
    }

    /// Verifies: REQ-CI-6257. Technique: scenario on a workspace of the
    /// test's own whose set was taken from a store holding its key: a run
    /// of the release tier, then a build for measuring. Oracle: finding 2
    /// of the review of releasesetonce: each builds its own, says `release:
    /// built <key>: <why>` under its key as every build is counted, and
    /// forgets what was taken before.
    #[test]
    fn a_run_that_publishes_or_measures_builds_its_own_and_says_so_under_its_key() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        stand_in(&root, "fn main() {}\n");
        let set = tool_and_stand_in();
        let (key, places) = stored_entry(scratch.path());
        let (stated, keyed) = (stated_stand_in(), keyed_as(key.clone()));
        let target = scratch.path().join("target");
        let request = Request {
            target: Some(target.clone()),
            ..Request::default()
        };
        let run = |chosen: &Chosen, request: &Request, places: &store::Places| {
            let (output, said) = Output::kept(false);
            let status = main(
                &output,
                &root,
                (chosen, request),
                (&*stated, &*keyed),
                places,
            );
            (status, said.status())
        };
        assert_eq!(run(&set, &request, &places).0, ExitCode::SUCCESS, "taken");
        let kept = target.join(RELEASE).join(store::TAKEN).join("set");
        assert!(kept.is_dir(), "what was taken kept");
        let publishing = store::Places {
            tier: Some(crate::model::Tier::Release.word().to_owned()),
            ..places.clone()
        };
        let (status, said) = run(&set, &request, &publishing);
        assert_eq!(status, ExitCode::SUCCESS);
        assert!(
            said.contains(&format!(
                "release: built {}: a run that publishes",
                key.name()
            )),
            "{said}"
        );
        assert!(!kept.exists(), "what was taken forgotten");
        assert_ne!(
            std::fs::read(target.join("release/stand-in")).expect("built"),
            STORED_STAND_IN,
            "built by the run"
        );
        // The tool alone, built for measuring: not started.
        let tool = Chosen {
            set: set.set[..1].to_vec(),
            tested: Vec::new(),
        };
        let measured = Request {
            measured: true,
            ..request.clone()
        };
        let (status, said) = run(&tool, &measured, &places);
        assert_eq!(status, ExitCode::SUCCESS);
        assert!(
            said.contains(&format!(
                "release: built {}: a build for measuring",
                key.name()
            )),
            "{said}"
        );
    }

    /// Requirement: a set that holds the Desktop's programs and not the
    /// release tool that gathers their tree is refused, naming the tool,
    /// and no tree is laid. Technique: partition on a workspace of the
    /// test's own -- the release tool's name as a program beside, a release
    /// tool of another name. Oracle: specification.
    #[test]
    fn the_desktop_s_programs_without_the_tool_that_gathers_their_tree_are_refused() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        let target = scratch.path().join("target");
        stand_in(&root, "fn main() {}\n");
        let set = [
            member(RELEASE_TOOL, RELEASE, Kind::Beside),
            member("stand-in", RELEASE, Kind::ReleaseTool),
            member("stand-in", RELEASE, Kind::Desktop),
        ];
        let refused = build(
            &Asked {
                root: &root,
                set: &set,
                tested: &[],
                configured: &[],
                target: &target,
                unchanged: false,
                messages: None,
                measured: false,
            },
            &Output::kept(false).0,
        )
        .expect_err("no tool gathers the tree");
        assert!(matches!(refused, Error::NoReleaseTool), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the release set holds the atomos Desktop's programs and not {RELEASE_TOOL}, the \
                 release tool that gathers its tree and builds its Manual"
            )
        );
        assert!(target.join("release/stand-in").is_file(), "the set built");
        assert!(!target.join(RELEASE).join(DESKTOP).exists(), "no tree laid");
        assert!(
            !target.join(RELEASE).join(MANUAL).exists(),
            "no manual built"
        );
    }

    /// Requirement: the neutral paths are refused, said, where the file is
    /// not there or misplaced. Technique: breakers. Oracle: specification.
    #[test]
    fn the_machine_s_paths_are_not_written_without_the_neutral_ones() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(remaps(scratch.path()), Err(Error::Unread { .. })));
        std::fs::create_dir_all(scratch.path().join("crates/atomos-engine/data"))
            .expect("its data");
        std::fs::write(scratch.path().join(PLACES), "checkout /a\n").expect("misplaced");
        assert!(matches!(
            remaps(scratch.path()),
            Err(Error::Misplaced(Misplaced::Unnamed))
        ));
    }

    /// Requirement: a release's build takes none of the flags, wrappers
    /// and time a caller's environment holds, which would make other bytes
    /// (and `RUSTFLAGS` would put the neutral paths aside); a build for
    /// measuring takes each, as its instrumentation is in them. Technique:
    /// both classes, every variable. Oracle: `build release`'s list.
    #[test]
    fn a_build_takes_none_of_the_caller_s_compiler_flags_but_for_measuring() {
        let codegen = [
            "CARGO_PROFILE_RELEASE_DEBUG",
            "CARGO_PROFILE_RELEASE_CODEGEN_UNITS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "CARGO_BUILD_TARGET",
            "CARGO_BUILD_RUSTDOCFLAGS",
        ];
        let machine = ["CARGO_BUILD_JOBS", "CARGO_HOME", "CARGO_TARGET_DIR", "PATH"];
        let inherited: Vec<std::ffi::OsString> =
            codegen.iter().chain(&machine).map(Into::into).collect();
        let release = super::uninherited(Program::cargo(), false, &inherited);
        let measuring = super::uninherited(Program::cargo(), true, &inherited);
        for name in atomos_cargo::environment::UNINHERITED
            .iter()
            .chain(&codegen)
        {
            assert!(release.withholds(name), "a release's build: {name}");
            assert!(!measuring.withholds(name), "a build for measuring: {name}");
        }
        for name in machine {
            assert!(!release.withholds(name), "the machine's: {name}");
        }
    }

    /// Requirement: cargo's and rustup's homes are their variables, or
    /// their directories in the user's home, and the directory of
    /// crates.io's crates cargo's home names is remapped with them; the
    /// compiler's commit is what `rustc -vV` says, and refused where it
    /// says none. Technique: equivalence classes -- a home reading
    /// crates.io, the host's crate store, no TOML. Oracle: cargo's and
    /// rustup's documentation, rustc's answer, finding 2 of the fourth
    /// interdiff review of releasesetonce.
    #[test]
    fn the_homes_and_the_compiler_s_commit_are_read_as_the_tools_say_them() {
        let set = |name: &str| match name {
            "CARGO_HOME" => Some("/c".into()),
            "RUSTUP_HOME" => Some("/r".into()),
            _ => Some("/h".into()),
        };
        assert_eq!(
            super::homes(&set),
            (PathBuf::from("/c"), PathBuf::from("/r"))
        );
        let home = |name: &str| (name == "HOME").then(|| "/h".into());
        assert_eq!(
            super::homes(&home),
            (PathBuf::from("/h/.cargo"), PathBuf::from("/h/.rustup"))
        );
        // The directory of crates.io's crates cargo's home names, where it
        // names one: what the build writes as crates.io's neutral place.
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let cargo_home = scratch.path().join("cargo");
        std::fs::create_dir(&cargo_home).expect("made");
        let in_scratch = |name: &str| match name {
            "CARGO_HOME" => Some(cargo_home.clone().into_os_string()),
            _ => Some("/r".into()),
        };
        assert_eq!(
            super::homes_and_crates(&in_scratch).expect("read"),
            (cargo_home.clone(), None, PathBuf::from("/r")),
            "a home that reads crates.io"
        );
        std::fs::write(
            cargo_home.join("config.toml"),
            super::store::crates_config(),
        )
        .expect("written");
        assert_eq!(
            super::homes_and_crates(&in_scratch).expect("read"),
            (
                cargo_home.clone(),
                Some(PathBuf::from(super::store::CRATES)),
                PathBuf::from("/r")
            ),
            "a home that reads the host's crate store"
        );
        std::fs::write(cargo_home.join("config.toml"), "[source\n").expect("written");
        assert!(matches!(
            super::homes_and_crates(&in_scratch),
            Err(Error::Store(_))
        ));
        assert_eq!(
            super::commit_of("rustc 1.101.0\ncommit-hash: 0123\nhost: x\n").expect("said"),
            "0123"
        );
        assert!(matches!(
            super::commit_of("rustc 1.101.0\n"),
            Err(Error::Unanswered { .. })
        ));
    }

    /// Verifies: REQ-BUILD-707. Technique: equivalence partitioning over
    /// `ATOMOS_TOOLCHAIN` before the release's flags are worked out -- not
    /// set, set to what the compiler says, set to another compiler -- and
    /// an answer of rustc's without its release. Oracle: Q-328 -- every
    /// build of the release's programs states the compiler as `rustc -vV`
    /// says it, its release and its commit, for the record of every image
    /// it builds to name; one set that says another is refused, naming
    /// both, as cargo would let it win.
    #[test]
    fn the_release_s_flags_state_the_compiler_and_refuse_another_already_set() {
        let verbose = "rustc 1.101.0 (fedcba987 2026-12-24)\nbinary: rustc\n\
                       commit-hash: fedcba9876543210fedcba9876543210fedcba98\n\
                       release: 1.101.0\n";
        let said = "1.101.0 fedcba9876543210fedcba9876543210fedcba98";
        for preset in [None, Some(said)] {
            assert_eq!(
                toolchain(verbose, preset).map_err(|error| atomos_error::said(&error)),
                Ok(said.to_owned()),
                "{preset:?}"
            );
        }
        let refused = toolchain(
            verbose,
            Some("1.100.0 0000000000000000000000000000000000000000"),
        )
        .map_err(|error| atomos_error::said(&error));
        assert_eq!(
            refused,
            Err("ATOMOS_TOOLCHAIN is set to \"1.100.0 \
                 0000000000000000000000000000000000000000\", and the compiler says \"1.101.0 \
                 fedcba9876543210fedcba9876543210fedcba98\": unset it"
                .to_owned())
        );
        assert!(matches!(
            toolchain("commit-hash: fedcba98\n", None),
            Err(Error::Unanswered {
                what: "its release",
                ..
            })
        ));
    }

    /// Verifies: REQ-BUILD-707. Technique: scenario -- the release's flags
    /// stated for the checkout this crate is in, as its build states them.
    /// Oracle: decision 0068 and Q-328 -- the two variables
    /// `ci/revision.py` states, then the compiler last, as [`toolchain`]
    /// reads `rustc -vV`'s answer.
    #[test]
    fn the_release_s_flags_are_the_checkout_s_revision_and_then_its_compiler() {
        let stated = super::stated(checkout())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let verbose = super::answered(&Program::new("rustc").arg("-vV"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let preset = std::env::var(super::TOOLCHAIN).ok();
        let compiler = toolchain(&verbose, preset.as_deref())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            stated
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["ATOMOS_COMMIT", "ATOMOS_COMMIT_DATE", super::TOOLCHAIN]
        );
        assert_eq!(
            stated.last().map(|(_, value)| value.as_str()),
            Some(compiler.as_str())
        );
    }
}
