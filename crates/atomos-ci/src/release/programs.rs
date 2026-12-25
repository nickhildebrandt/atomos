// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask release programs`: the one way every program a release
//! carries is built ([decision 0318](../../../../docs/decisions/0318-one-build-for-every-image.md),
//! roadmap M2.32) -- by the effect stage, the release step, the README and
//! every hint that tells a working copy how to build a program
//! ([`atomos_programs::BUILT_BY`]).
//!
//! **One set, built together.** The set is the command line, every program
//! the Debian package puts beside it, the tools a release is made with and
//! the atomos Desktop's programs ([`set`]), from the one table of programs
//! (`atomos-programs`). Cargo resolves the features of the packages one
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
//! **The release step builds nothing new** (`--unchanged`): it asks for
//! the set again, the same way, and fails where cargo compiles anything
//! anew -- the package would hold programs the effect stage did not test.
//!
//! `--list` prints the set, a program a line: its package, its name, its
//! profile and its part ([`Part`]) -- what the shell's steps read of it.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_output::Output;

use crate::process::{self, Program};

/// The platform a release is built for.
pub const PLATFORM: &str = "x86_64-unknown-linux-gnu";

/// The profile every program is built with but those whose panic strategy
/// needs another (`atomos_programs::Program::profile`).
pub const RELEASE: &str = "release";

/// The command line, which the Debian package installs as `/usr/bin/atomos`.
pub const COMMAND_LINE: Member = Member {
    package: "atomos-cli",
    program: "atomos",
    profile: RELEASE,
    part: Part::CommandLine,
    schema: false,
    directory: Some("usr/lib/atomos"),
};

/// The tools a release is made with and never ships: `atomos-manual-build`
/// builds the atomos Manual's HTML and gathers the Desktop's tree.
pub const TOOLS: [Member; 1] = [Member {
    package: "atomos-manual-build",
    program: "atomos-manual-build",
    profile: RELEASE,
    part: Part::Tool,
    schema: false,
    directory: None,
}];

/// How a settings schema's file is named (GIO's `GSettings` schemas).
pub const SCHEMA_SUFFIX: &str = ".gschema.xml";

/// The file of neutral paths, under the checkout, which the engine's build
/// of the programs in their own environment reads too.
pub const PLACES: &str = "crates/atomos-engine/data/release-paths";

/// The longest one cargo build of the set may take: the router's VM built
/// the release programs anew in 8 min 15 s on 6 cores (decision 0115), and
/// the desktop's at most quadruple that; a slower day ten times as long.
pub const WITHIN: Duration = Duration::from_hours(3);

/// How long the tools that answer at once may take.
const ASKED_WITHIN: Duration = Duration::from_secs(300);

/// What a program of the set is to a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// The command line, `atomos`.
    CommandLine,
    /// A program the Debian package puts beside the command line, in
    /// `/usr/lib/atomos` (decision 0069): `atomos_programs::beside`.
    Beside,
    /// A tool a release is made with, never shipped.
    Tool,
    /// A program of the atomos Desktop's tree: `atomos_programs::desktop`.
    Desktop,
}

impl Part {
    /// The word `--list` writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::CommandLine => "command-line",
            Self::Beside => "beside",
            Self::Tool => "tool",
            Self::Desktop => "desktop",
        }
    }
}

/// A member of the set, a program: the package that builds it, its name,
/// the profile it is built with, what it is to a release and the directory
/// a system holds it in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    /// The package.
    pub package: &'static str,
    /// The program's name.
    pub program: &'static str,
    /// The cargo profile.
    pub profile: &'static str,
    /// What it is to a release.
    pub part: Part,
    /// Whether it carries a settings schema, which the Desktop's tree then
    /// holds.
    pub schema: bool,
    /// The directory a system holds it in, below `/` (the table's
    /// [`atomos_programs::Program::path`]'s): none for a tool, which no
    /// system holds.
    pub directory: Option<&'static str>,
}

impl Member {
    /// A program of the one table, as the part `part` of the set.
    fn of(program: &atomos_programs::Program, part: Part) -> Self {
        Self {
            package: program.package,
            program: program.name,
            profile: program.profile,
            part,
            schema: program.carries(atomos_programs::Datum::Schema),
            directory: directory_of(program.path),
        }
    }

    /// Its line of `--list`: package, program, profile, part and directory,
    /// `-` for none.
    #[must_use]
    pub fn listed(&self) -> String {
        format!(
            "{} {} {} {} {}",
            self.package,
            self.program,
            self.profile,
            self.part.word(),
            self.directory.unwrap_or("-")
        )
    }
}

/// The directory below `/` a system holds the program at `path` in.
fn directory_of(path: &'static str) -> Option<&'static str> {
    path.rsplit_once('/')
        .map(|(directory, _)| directory.trim_start_matches('/'))
}

/// The set a release builds, in [`Part`]'s order: the command line, every
/// program beside it, the tools, the Desktop's programs.
#[must_use]
pub fn set() -> Vec<Member> {
    std::iter::once(COMMAND_LINE)
        .chain(
            atomos_programs::beside()
                .into_iter()
                .map(|program| Member::of(program, Part::Beside)),
        )
        .chain(TOOLS)
        .chain(
            atomos_programs::desktop()
                .into_iter()
                .map(|program| Member::of(program, Part::Desktop)),
        )
        .collect()
}

/// The set's packages by profile, a cargo build each: [`RELEASE`] first,
/// then the others by name, each package once in the order the set names
/// it.
#[must_use]
pub fn profiles(set: &[Member]) -> Vec<(&'static str, Vec<&'static str>)> {
    let mut profiles: Vec<(&'static str, Vec<&'static str>)> = Vec::new();
    for built in set {
        match profiles
            .iter_mut()
            .find(|(profile, _)| *profile == built.profile)
        {
            Some((_, packages)) if packages.contains(&built.package) => {}
            Some((_, packages)) => packages.push(built.package),
            None => profiles.push((built.profile, vec![built.package])),
        }
    }
    profiles.sort_by_key(|(profile, _)| (*profile != RELEASE, *profile));
    profiles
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
    /// cargo's home, rustup's home, and the standard library's sources
    /// last, as the last prefix that matches is the one rustc takes.
    #[must_use]
    pub fn flags(&self) -> Vec<String> {
        [
            (self.checkout.clone(), self.neutral.checkout.clone()),
            (self.cargo_home.clone(), self.neutral.cargo_home.clone()),
            (self.rustup_home.clone(), self.neutral.rustup_home.clone()),
            (
                self.sysroot.join("lib/rustlib/src/rust"),
                format!("/rustc/{}", self.compiler),
            ),
        ]
        .into_iter()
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
    Program(#[from] process::Error),
    /// A program ran and failed; what it said is said above.
    #[error("{program} failed with status {status}")]
    Failed {
        /// The program and its arguments.
        program: String,
        /// Its status.
        status: i32,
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
    /// The Desktop's tree could not be laid.
    #[error("the atomos Desktop's tree could not be laid in {}", path.display())]
    Unlaid {
        /// Where.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// The machine's paths of the checkout at `root` and the neutral ones
/// [`PLACES`] names: the homes as cargo and rustup find them, and the
/// toolchain's root and commit as the checkout's rustc says them.
///
/// # Errors
///
/// [`PLACES`] unread or misplaced; rustc not run, failed, or answered
/// without its commit.
pub fn remaps(root: &Path) -> Result<Remaps, Error> {
    let path = root.join(PLACES);
    let text = fs::read_to_string(&path).map_err(|source| Error::Unread { path, source })?;
    let neutral = read_places(&text)?;
    let (cargo_home, rustup_home) = homes(&|name| std::env::var_os(name));
    let rustc = |words: &[&str]| answered(&Program::new("rustc").args(words).current_dir(root));
    let sysroot = PathBuf::from(rustc(&["--print", "sysroot"])?.trim_end());
    let compiler = commit_of(&rustc(&["-vV"])?)?;
    Ok(Remaps {
        checkout: root.to_path_buf(),
        cargo_home,
        rustup_home,
        sysroot,
        compiler,
        neutral,
    })
}

/// cargo's and rustup's homes, as each finds its own: its variable, where
/// `variable` names it, or its directory in the user's home.
fn homes(variable: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> (PathBuf, PathBuf) {
    let of = |name: &str, directory: &str| match variable(name) {
        Some(set) => PathBuf::from(set),
        None => PathBuf::from(variable("HOME").unwrap_or_default()).join(directory),
    };
    (of("CARGO_HOME", ".cargo"), of("RUSTUP_HOME", ".rustup"))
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
        let message: serde_json::Value =
            serde_json::from_str(line).map_err(|source| Error::Message {
                line: line.to_owned(),
                why: atomos_error::said(&source),
            })?;
        let artefact =
            message.get("reason").and_then(serde_json::Value::as_str) == Some("compiler-artifact");
        let fresh = message.get("fresh").and_then(serde_json::Value::as_bool);
        let name = message
            .pointer("/target/name")
            .and_then(serde_json::Value::as_str);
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
    /// What is built.
    pub set: &'a [Member],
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
/// Desktop's tree gathered where the set holds its programs.
///
/// # Errors
///
/// A build failed, or with `unchanged` compiled anything anew
/// ([`Error::Anew`]); the messages could not be kept; the tree could not be
/// gathered.
pub fn build(asked: &Asked<'_>, output: &Output) -> Result<(), Error> {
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
    for (profile, packages) in profiles(asked.set) {
        let build = cargo()
            .args([
                "build",
                "--quiet",
                "--locked",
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
        output.relayed(&String::from_utf8_lossy(&said.errors));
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
    if asked.unchanged && !compiled.is_empty() {
        compiled.sort();
        compiled.dedup();
        return Err(Error::Anew { names: compiled });
    }
    let desktop: Vec<&Member> = asked
        .set
        .iter()
        .filter(|member| member.part == Part::Desktop)
        .collect();
    if !desktop.is_empty() {
        let release = asked.target.join(RELEASE);
        let into = release.join("desktop");
        let tool = Program::new(release.join(TOOLS[0].program))
            .args(["desktop", "build", "--into"])
            .arg(&into)
            .env("CARGO_TARGET_DIR", asked.target)
            .current_dir(asked.root);
        // The Desktop carries settings schemas where one of its programs
        // declares one, which the tree then holds in one directory.
        let schemas = desktop.iter().any(|member| member.schema);
        gathered(&into, &tool, (&compiler, schemas), output)?;
    }
    Ok(())
}

/// `program` given none of what a caller's environment could have the
/// compiler or cargo do, of the variables named `inherited`
/// ([`uninheritable`]), as a release's build takes none, unless `measured`:
/// a build for measuring is instrumented by the caller's flags and wrapper.
#[must_use]
pub fn uninherited(mut program: Program, measured: bool, inherited: &[OsString]) -> Program {
    if !measured {
        let named = super::build::UNINHERITED.map(OsString::from);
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
/// flags, wrappers and time `release build` takes none of
/// ([`super::build::UNINHERITED`]), and cargo's environment form of its
/// configuration's codegen keys -- a profile's (`CARGO_PROFILE_*`), a
/// platform's (`CARGO_TARGET_<triple>_*`) and the build's (`CARGO_BUILD_*`,
/// its target among them) -- which make other bytes or put them elsewhere.
/// The number of jobs, cargo's home and the target directory are the
/// machine's, and stay.
#[must_use]
pub fn uninheritable(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    super::build::UNINHERITED.contains(&name.as_ref())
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
    match fs::remove_dir_all(into) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(unlaid(error)),
        _ => {}
    }
    let run = |step: &Program| {
        let said = step.output(WITHIN)?;
        output.relayed(&String::from_utf8_lossy(&said.output));
        output.relayed(&String::from_utf8_lossy(&said.errors));
        if said.exit.success() {
            Ok(())
        } else {
            Err(Error::Failed {
                program: step.said(),
                status: said.exit.status(),
            })
        }
    };
    let laid = (|| {
        run(tool)?;
        let found = schema_directories(into).map_err(unlaid)?;
        match (found.as_slice(), schemas) {
            ([], false) => Ok(()),
            ([directory], true) => {
                run(&compiler(directory))?;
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
    })();
    if laid.is_err() {
        // What the failed step laid goes; its own error is the one said.
        let _ = fs::remove_dir_all(into);
    }
    laid
}

/// The target directory cargo builds into, as it says it.
fn target_directory(cargo: &Program) -> Result<PathBuf, Error> {
    let metadata =
        cargo
            .clone()
            .args(["metadata", "--format-version", "1", "--no-deps", "--locked"]);
    let said = answered(&metadata)?;
    let read: serde_json::Value = serde_json::from_str(&said).map_err(|source| Error::Message {
        line: said.clone(),
        why: atomos_error::said(&source),
    })?;
    read.get("target_directory")
        .and_then(serde_json::Value::as_str)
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

/// What `release programs` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Programs {
    /// `--list`: the set, a line each.
    List,
    /// A build.
    Build(Request),
}

/// What `release programs` takes.
pub const USAGE: &str = "programs [--measured] [--unchanged] [--target-dir <directory>] \
                         [--messages <file>] | programs --list";

/// `release programs`' words after `programs` read: `--list` alone, or
/// each option of a build at most once, in any order.
///
/// # Errors
///
/// The words are not those.
pub fn read(words: &[String]) -> Result<Programs, super::Misused> {
    if let [only] = words
        && only == "--list"
    {
        return Ok(Programs::List);
    }
    let (mut measured, mut unchanged, mut target, mut messages) = (false, false, None, None);
    let mut rest = words;
    while let Some((word, more)) = rest.split_first() {
        rest = match (word.as_str(), more) {
            ("--measured", _) if !measured => {
                measured = true;
                more
            }
            ("--unchanged", _) if !unchanged => {
                unchanged = true;
                more
            }
            ("--target-dir", [value, after @ ..]) if target.is_none() => {
                target = Some(PathBuf::from(value));
                after
            }
            ("--messages", [value, after @ ..]) if messages.is_none() => {
                messages = Some(PathBuf::from(value));
                after
            }
            _ => return Err(super::Misused::Words(USAGE)),
        };
    }
    Ok(Programs::Build(Request {
        measured,
        unchanged,
        target,
        messages,
    }))
}

/// `release programs --list`: the set, a line each ([`Member::listed`]).
pub fn list() -> std::process::ExitCode {
    let mut listed = String::new();
    for member in set() {
        listed.push_str(&member.listed());
        listed.push('\n');
    }
    atomos_output::answer(&listed);
    std::process::ExitCode::SUCCESS
}

/// What a build is asked besides the set: `--measured`, `--unchanged`,
/// `--target-dir` and `--messages`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    /// The source paths kept, for measuring.
    pub measured: bool,
    /// Nothing compiled anew.
    pub unchanged: bool,
    /// Where cargo builds, where not cargo's own choice.
    pub target: Option<PathBuf>,
    /// Where cargo's JSON messages are added.
    pub messages: Option<PathBuf>,
}

/// What states the revision of the checkout at a path: its variables and
/// their values ([`stated`]).
pub type Stating = dyn Fn(&Path) -> Result<Vec<(String, String)>, Error>;

/// `release programs` run in the checkout at `root` for `set`, the revision
/// stated by `stated`: its status. Where the caller noted the signals, one
/// ends the build with its process group, and the status is `128 + n`, as
/// `release build`'s.
pub fn main(
    output: &Output,
    root: &Path,
    (set, request): (&[Member], &Request),
    stated: &Stating,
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
        build(
            &Asked {
                root,
                set,
                configured: &configured,
                target: &target,
                unchanged: request.unchanged,
                messages: request.messages.as_deref(),
                measured: request.measured,
            },
            output,
        )?;
        Ok(target)
    })();
    match made {
        Ok(target) => {
            output.note(&format!(
                "built: {} program(s) in {}",
                set.len(),
                target.join(RELEASE).display()
            ));
            std::process::ExitCode::SUCCESS
        }
        Err(Error::Program(process::Error::Interrupted { program, signal })) => {
            output.error(&format!("{program} was ended by signal {signal}"));
            std::process::ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX))
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            std::process::ExitCode::FAILURE
        }
    }
}

/// The revision the checkout at `root` is, as `ci/revision.py` states it
/// (decision 0068).
///
/// # Errors
///
/// [`Error::Unstated`], with what it said.
pub fn stated(root: &Path) -> Result<Vec<(String, String)>, Error> {
    crate::task::revision(root).map_err(|error| Error::Unstated(Box::new(error)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_output::Output;

    use super::{
        Asked, COMMAND_LINE, Error, Member, Misplaced, PLACES, PLATFORM, Part, Places, Programs,
        RELEASE, Remaps, Request, SCHEMA_SUFFIX, TOOLS, anew, build, compiler, configured,
        gathered, main, profiles, read, read_places, remaps, set, target_directory, target_of,
    };
    use crate::process::{self, Program};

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

    fn words(text: &[&str]) -> Vec<String> {
        text.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: REQ-CI-493.
    /// Requirement: the set is the command line, every program the table
    /// derives beside it, the tools and every program of the Desktop root,
    /// in that order, each with the table's profile (decision 0318).
    /// Technique: equivalence with the table's own sets. Oracle:
    /// `atomos_programs::beside` and `atomos_programs::desktop`.
    #[test]
    fn the_set_is_the_command_line_the_programs_beside_it_the_tools_and_the_desktop_s() {
        let of = |program: &atomos_programs::Program, part| Member {
            package: program.package,
            program: program.name,
            profile: program.profile,
            part,
            schema: program.carries(atomos_programs::Datum::Schema),
            directory: Some(program.role.directory().trim_start_matches('/')),
        };
        let mut expected = vec![COMMAND_LINE];
        expected.extend(
            atomos_programs::beside()
                .into_iter()
                .map(|program| of(program, Part::Beside)),
        );
        expected.extend(TOOLS);
        expected.extend(
            atomos_programs::desktop()
                .into_iter()
                .map(|program| of(program, Part::Desktop)),
        );
        assert_eq!(set(), expected);
        let names: BTreeSet<&str> = set().iter().map(|member| member.program).collect();
        assert_eq!(names.len(), set().len(), "each program once");
        assert!(set().iter().any(|member| member.part == Part::Desktop));
        assert!(
            set().iter().any(|member| member.profile != RELEASE),
            "the compositor's profile unwinds"
        );
        assert!(
            set().iter().any(|member| member.schema),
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
        let manifest: toml::Table = text.parse().expect("TOML");
        let bins: Vec<&str> = manifest["bin"]
            .as_array()
            .expect("its binaries")
            .iter()
            .filter_map(|bin| bin.get("name")?.as_str())
            .collect();
        assert_eq!(
            manifest["package"]["name"].as_str(),
            Some(COMMAND_LINE.package)
        );
        assert!(bins.contains(&COMMAND_LINE.program), "{bins:?}");
        let mut packaged = BTreeSet::new();
        for asset in manifest["package"]["metadata"]["deb"]["assets"]
            .as_array()
            .expect("the package's assets")
        {
            // A list of three, or a table with its source and dest.
            let (source, dest) = match asset {
                toml::Value::Array(fields) => (fields[0].as_str(), fields[1].as_str()),
                toml::Value::Table(fields) => (
                    fields.get("source").and_then(toml::Value::as_str),
                    fields.get("dest").and_then(toml::Value::as_str),
                ),
                other => panic!("an asset is a list or a table: {other}"),
            };
            if let Some(program) = source
                .and_then(|source| source.strip_prefix("target/release/"))
                .filter(|path| !path.contains('/'))
            {
                packaged.insert((program.to_owned(), dest.unwrap_or_default().to_owned()));
            }
        }
        let shipped: BTreeSet<(String, String)> = set()
            .iter()
            .filter(|member| matches!(member.part, Part::CommandLine | Part::Beside))
            .map(|member| (member.program.to_owned(), "usr/lib/atomos/".to_owned()))
            .collect();
        assert_eq!(packaged, shipped);
    }

    /// Requirement: the one command every hint names is this task's command
    /// line (decision 0318). Technique: the constant read by the task's own
    /// reader. Oracle: a build with nothing asked besides.
    #[test]
    fn the_command_every_hint_names_is_this_task() {
        let typed = words(&atomos_programs::BUILT_BY.split(' ').collect::<Vec<_>>());
        let [cargo, xtask, task, rest @ ..] = typed.as_slice() else {
            panic!("cargo xtask <task> ...: {typed:?}");
        };
        assert_eq!((cargo.as_str(), xtask.as_str()), ("cargo", "xtask"));
        assert_eq!(task, "release");
        assert_eq!(
            super::super::read_command(rest),
            Ok(super::super::Command::Programs(Programs::Build(
                Request::default()
            )))
        );
    }

    /// Requirement: `release programs` takes `--list` alone, or each
    /// option of a build at most once, in any order. Technique: equivalence
    /// classes and boundaries. Oracle: the usage.
    #[test]
    fn its_words_are_the_list_or_each_option_of_a_build_once() {
        assert_eq!(read(&words(&["--list"])), Ok(Programs::List));
        assert_eq!(
            read(&words(&[
                "--messages",
                "/m",
                "--unchanged",
                "--target-dir",
                "/t",
                "--measured"
            ])),
            Ok(Programs::Build(Request {
                measured: true,
                unchanged: true,
                target: Some(PathBuf::from("/t")),
                messages: Some(PathBuf::from("/m")),
            }))
        );
        for refused in [
            &["--list", "--measured"][..],
            &["--measured", "--measured"],
            &["--unchanged", "--unchanged"],
            &["--target-dir"],
            &["--target-dir", "/a", "--target-dir", "/b"],
            &["--messages"],
            &["--messages", "/a", "--messages", "/b"],
            &["--release"],
            &["programs"],
        ] {
            assert_eq!(
                read(&words(refused)),
                Err(super::super::Misused::Words(super::USAGE)),
                "{refused:?}"
            );
        }
    }

    /// Requirement: one cargo build a profile, `release` first, each
    /// package once, in the order the set names it. Technique: a set of
    /// three profiles with a package named twice. Oracle: specification.
    #[test]
    fn the_set_is_built_one_profile_at_a_time_release_first() {
        let member = |package, profile| Member {
            package,
            program: package,
            profile,
            part: Part::Desktop,
            schema: false,
            directory: None,
        };
        let set = [
            member("c", "unwinding"),
            member("a", RELEASE),
            member("b", "aborting"),
            member("d", RELEASE),
            member("a", RELEASE),
            member("e", "unwinding"),
        ];
        assert_eq!(
            profiles(&set),
            vec![
                (RELEASE, vec!["a", "d"]),
                ("aborting", vec!["b"]),
                ("unwinding", vec!["c", "e"]),
            ]
        );
        let real = profiles(&super::set());
        assert_eq!(real.first().map(|(profile, _)| *profile), Some(RELEASE));
        let built: usize = real.iter().map(|(_, packages)| packages.len()).sum();
        assert_eq!(built, super::set().len(), "every program's package, once");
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
    /// library's last, each a TOML string cargo reads back as written.
    /// Technique: a statement and paths with a quote and a backslash.
    /// Oracle: cargo's `--config` grammar, TOML's basic strings.
    #[test]
    fn a_build_states_the_revision_and_writes_the_machine_s_paths_as_neutral_ones() {
        let stated = vec![
            ("ATOMOS_COMMIT".to_owned(), "ab-dirty".to_owned()),
            ("ATOMOS_COMMIT_DATE".to_owned(), "2026-12-24".to_owned()),
        ];
        let remaps = Remaps {
            checkout: PathBuf::from("/home/a \"b\"/atomos"),
            cargo_home: PathBuf::from("/home/c\\d"),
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
        let output = Output::new(false);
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
        assert!(matches!(unemptied, Error::Unlaid { .. }), "{unemptied:?}");
        assert!(into.is_file(), "nothing laid over it");

        assert_eq!(
            compiler(Path::new("/t/schemas")).said(),
            "glib-compile-schemas --strict --targetdir /t/schemas /t/schemas"
        );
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
    /// is `main`, a stand-in for the tool that lays the Desktop's tree, an
    /// empty one, the lock, the neutral paths and a release profile that
    /// keeps the paths it was built at.
    fn stand_in(root: &Path, main: &str) {
        let tool = TOOLS[0].package;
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
             std::fs::create_dir_all(format!(\"{}/usr/bin\", words[4])).expect(\"laid\");\n}\n",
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
        let set = [Member {
            package: "stand-in",
            program: "stand-in",
            profile: RELEASE,
            part: Part::Beside,
            schema: false,
            directory: Some("usr/lib/atomos"),
        }];
        let stated = [("ATOMOS_STAND_IN".to_owned(), "stated".to_owned())];
        let remaps = remaps(&root).expect("the machine's paths");
        assert_eq!(remaps.checkout, root);
        let neutral = configured(&stated, Some(&remaps));
        let output = Output::new(false);
        let asked = |configured: &[String], unchanged, messages: Option<&Path>| {
            build(
                &Asked {
                    root: &root,
                    set: &set,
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

    /// Requirement: `release programs` builds the set into the target
    /// directory asked, the Desktop's tree with it, and succeeds; where the
    /// revision cannot be stated it fails, and where a signal ended a step,
    /// its status is `128 + n`. Technique: scenario on a workspace of the
    /// test's own, the revision stood in for. Oracle: the tree laid, the
    /// status.
    #[test]
    fn its_status_is_the_build_s_and_a_signal_s_number_above_128() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let root = scratch.path().join("checkout");
        stand_in(&root, "fn main() {}\n");
        let set = [
            TOOLS[0],
            Member {
                package: "stand-in",
                program: "stand-in",
                profile: RELEASE,
                part: Part::Desktop,
                schema: false,
                directory: Some("usr/bin"),
            },
        ];
        let output = Output::new(false);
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
            main(&output, &root, (&set, &request), &stated),
            ExitCode::SUCCESS
        );
        assert!(
            target.join("release/desktop/usr/bin").is_dir(),
            "the tree laid"
        );
        assert!(target.join("release/stand-in").is_file());
        let measured = Request {
            measured: true,
            ..request.clone()
        };
        // The tool alone: built for measuring, it is not started, as a run
        // that measures would count it.
        assert_eq!(
            main(&output, &root, (&set[..1], &measured), &stated),
            ExitCode::SUCCESS,
            "built for measuring"
        );

        // The stand-in checkout has no `ci/revision.py` to state it.
        assert!(matches!(
            super::stated(&root),
            Err(Error::Unstated(why)) if matches!(*why, crate::task::Error::Unstated { .. })
        ));
        assert_eq!(
            main(&output, &root, (&set, &request), &super::stated),
            ExitCode::FAILURE
        );
        let interrupted = |_: &Path| -> Result<Vec<(String, String)>, Error> {
            Err(Error::Program(process::Error::Interrupted {
                program: "cargo build".to_owned(),
                signal: 15,
            }))
        };
        assert_eq!(
            main(&output, &root, (&set, &request), &interrupted),
            ExitCode::from(143)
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
    /// both classes, every variable. Oracle: `release build`'s list.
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
        for name in super::super::build::UNINHERITED.iter().chain(&codegen) {
            assert!(release.withholds(name), "a release's build: {name}");
            assert!(!measuring.withholds(name), "a build for measuring: {name}");
        }
        for name in machine {
            assert!(!release.withholds(name), "the machine's: {name}");
        }
    }

    /// Requirement: cargo's and rustup's homes are their variables, or
    /// their directories in the user's home; the compiler's commit is what
    /// `rustc -vV` says, and refused where it says none. Technique:
    /// equivalence classes. Oracle: cargo's and rustup's documentation,
    /// rustc's answer.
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
        assert_eq!(
            super::commit_of("rustc 1.101.0\ncommit-hash: 0123\nhost: x\n").expect("said"),
            "0123"
        );
        assert!(matches!(
            super::commit_of("rustc 1.101.0\n"),
            Err(Error::Unanswered { .. })
        ));
    }

    /// Verifies: REQ-CI-493.
    /// Requirement: `--list` writes the set a line each, as the shell's
    /// steps read it: package, program, profile, part and the directory a
    /// system holds it in, `-` for a tool. Technique: the command line's
    /// member and the tool. Oracle: specification.
    #[test]
    fn a_member_is_listed_by_its_package_program_profile_part_and_directory() {
        assert_eq!(
            COMMAND_LINE.listed(),
            "atomos-cli atomos release command-line usr/lib/atomos"
        );
        assert_eq!(
            TOOLS[0].listed(),
            "atomos-manual-build atomos-manual-build release tool -"
        );
        assert_eq!(
            super::directory_of("/usr/libexec/atomos/atomos-archive-reader"),
            Some("usr/libexec/atomos")
        );
        assert_eq!(super::directory_of("init"), None);
        assert_eq!(
            [Part::CommandLine, Part::Beside, Part::Tool, Part::Desktop].map(Part::word),
            ["command-line", "beside", "tool", "desktop"]
        );
    }
}
