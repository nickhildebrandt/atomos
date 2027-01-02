// SPDX-License-Identifier: Apache-2.0

//! The complete corresponding source of a program the release carries under
//! the GPL, version 2 -- the atomos Shell, `aosh`, fish adopted under
//! GPL-2.0-only (D-20261223-0301, D-20261223-0532) -- as a file of the same
//! release: section 3 of the licence, "If distribution of executable or
//! object code is made by offering access to copy from a designated place,
//! then offering equivalent access to copy the source code from the same
//! place counts as distribution of the source code"
//! (`LICENSES/GPL-2.0-only.txt`; the coordinator's ruling of 2026-12-31,
//! CONTRIBUTING §11). The release's own files are the place the source goes:
//! the Debian package the release carries today leaves with 06-onerelease
//! (D-20261225-0926-6), and no other package will carry the program.
//!
//! **Which programs** ([`owing`]): each of the release set ([`set`]) whose
//! package conveys it under GPL-2.0-only, as the `deps` stage holds a
//! program's licence (`crate::deps::licences`): the licence its manifest
//! declares it conveyed under, or its crate's own -- read from the commit by
//! Git, so that the signing lane, which holds no checkout, tells it as the
//! build does. No other program of the release is under that licence, and
//! a release without one writes no source file and holds no condition.
//!
//! **What its source holds** ([`written`], `<program>-<version>-source.tar`,
//! one directory of that name):
//!
//! - every crate of the workspace the program's build compiles, along its
//!   normal and build edges as the release's cargo invocation resolves them,
//!   whole, as the checkout's index names them and its files hold them,
//!   with every crate of the workspace those reach for another platform or
//!   feature, which cargo reads to resolve them -- each manifest without
//!   its `[dev-dependencies]`, which link a crate's tests alone and name
//!   crates the source does not hold (D-20261230-0340);
//! - the sources of every crate of a registry it compiles, as `cargo vendor`
//!   lays them (`vendor/<name>-<version>`), with each one cargo needs to
//!   resolve them on another platform;
//! - the workspace's manifest, its members those crates; its lock, as cargo
//!   prunes it to them, held to name no crate at another version or
//!   checksum than the commit's; its toolchain; its configuration, with the
//!   vendored crates put in place of the registry's and the revision the
//!   release stated (decision 0068); the licences' texts;
//! - `release-features`, a crate of no code that depends on every crate the
//!   program links with the features the release's one cargo invocation
//!   turned on in it: cargo unifies a crate's features across what one
//!   invocation builds (decision 0159), so the program built alone would be
//!   resolved otherwise -- measured 2027-01-01 on 792231560264: `bitflags`
//!   without `std`, `num-traits` without `i128` -- and built with this
//!   crate the crates it links are resolved as the release resolved them
//!   (what its build scripts and procedural macros are built with, for the
//!   building machine, cargo resolves apart, as it did for the release);
//! - `BUILDING`, the recipe: the one command that builds the program from
//!   the directory alone, offline, with the profile the release set names
//!   ([`Owed::recipe`]), and what it leaves out as section 3's exception
//!   allows -- the compiler, the C library, the kernel and the system
//!   libraries a build script finds through pkg-config.
//!
//! The archive is the same bytes from the same commit: its members in the
//! order of their names, owned by 0/0, dated the commit's time, of the mode
//! 0755 or 0644 by whether the checkout holds a file executable.
//!
//! **The condition**, held twice. `release build` proves each source it
//! writes before it lists it ([`proved`]): unpacked on its own, it holds
//! every crate the program's build compiles, names the recipe with the set's
//! profile, turns on the release's features, and builds the program by its
//! recipe from the archive alone, offline, handed the caller's path and homes
//! of nothing -- or the build fails and leaves no release. `cargo vendor`
//! takes the registry's crates from the building machine's own source of
//! them, which must hold every crate of the lock: the build VMs' crate store
//! does. `release request`, which holds the build's list and statement alone,
//! signs no release whose set carries such a program and whose `SHA256SUMS`
//! lists no source of it ([`listed`]); the signature covers the list, and so
//! the source's bytes.
//!

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufWriter, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_archive::name::{Bounds, Form, Name};
use atomos_archive::tar::{Format, Header, Kind, Writer};

use crate::deps::licences::SHELL;
use crate::deps::metadata::{self, Metadata, Package};
use crate::process::{self, Program};
use crate::release::programs::{PLATFORM, toml_string};
use crate::release::set;
use crate::release::sums::Entry;
use crate::repository;

/// How a source's file name ends, after its program's name and the
/// release's version.
pub const SUFFIX: &str = "-source.tar";

/// The recipe, in the archive's directory.
pub const RECIPE: &str = "BUILDING";

/// What the recipe's command line begins with, as `INSTALL.txt` marks a
/// command to type.
pub const PROMPT: &str = "$ ";

/// The crate of no code that turns on the release's features, its
/// directory and its package's name.
pub const FEATURES: &str = "release-features";

/// Where the registry's crates lie, in the archive's directory.
pub const VENDOR: &str = "vendor";

/// The configuration, in the archive's directory and the workspace's.
pub const CONFIG: &str = ".cargo/config.toml";

/// The files of the workspace's root the archive holds beside its crates:
/// the manifest, the lock, the toolchain and the configuration.
const ROOT_FILES: [&str; 4] = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", CONFIG];

/// The licences' texts, the workspace's directory of them.
const LICENCES: &str = "LICENSES/";

/// The source cargo names crates.io by, which the vendored crates replace.
const REGISTRY: &str = "crates-io";

/// The source the vendored crates are, in the archive's configuration.
const VENDORED: &str = "vendored-sources";

/// How long cargo may take to say a graph or a tree: about a second on the
/// workspace, offline.
const ASKED_WITHIN: Duration = Duration::from_mins(5);

/// How long `cargo vendor` may take to lay the crates from the machine's
/// own, offline: seconds; a slow disk ten times as long.
const VENDORED_WITHIN: Duration = Duration::from_mins(30);

/// How long the program's build from its source may take: the Shell built
/// with the release profile, fat LTO and one codegen unit, in minutes; a
/// slower day ten times as long.
pub const BUILT_WITHIN: Duration = Duration::from_hours(1);

/// A crate the program's build compiles: its name and version, and its
/// directory from the workspace's root where it is a member.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Compiled {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// Its directory, where it is a crate of the workspace.
    pub member: Option<String>,
}

impl Compiled {
    /// Where the archive holds its manifest, below the archive's directory.
    #[must_use]
    pub fn manifest(&self) -> String {
        match &self.member {
            Some(directory) => format!("{directory}/Cargo.toml"),
            None => format!("{VENDOR}/{}-{}/Cargo.toml", self.name, self.version),
        }
    }
}

/// A crate the program links, with the features the release turned on in
/// it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pinned {
    /// The crate.
    pub of: Compiled,
    /// Its features, in order.
    pub features: BTreeSet<String>,
}

/// A program the release carries under GPL-2.0-only, and what its source
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owed {
    /// The program.
    pub program: String,
    /// Its package.
    pub package: String,
    /// The profile the release set builds it with.
    pub profile: String,
    /// The directory below `/` a system holds it in, as the release set
    /// names it: none for a tool.
    pub directory: Option<String>,
    /// Every crate its build compiles, along normal and build edges, as the
    /// release resolves them for its platform -- itself among them --, and
    /// every crate of the workspace those reach for another platform or
    /// feature, which cargo reads to resolve them.
    pub compiled: BTreeSet<Compiled>,
    /// Every crate it links but itself, with the release's features.
    pub pinned: BTreeSet<Pinned>,
    /// The crates whose build scripts find a system library through
    /// pkg-config.
    pub system: BTreeSet<String>,
}

impl Owed {
    /// The name of its source in a release of `version`.
    #[must_use]
    pub fn file(&self, version: &str) -> String {
        file_name(&self.program, version)
    }

    /// The recipe's command, word by word: cargo building the program's
    /// package and [`FEATURES`] from the lock, offline, with the profile
    /// the release set names.
    #[must_use]
    pub fn recipe(&self) -> Vec<String> {
        [
            "cargo",
            "build",
            "--locked",
            "--offline",
            "--profile",
            self.profile.as_str(),
            "-p",
            self.package.as_str(),
            "-p",
            FEATURES,
        ]
        .map(str::to_owned)
        .to_vec()
    }

    /// Where its build leaves the program, below the archive's directory.
    #[must_use]
    pub fn built(&self) -> String {
        let directory = match self.profile.as_str() {
            "dev" | "test" => "debug",
            "bench" => "release",
            other => other,
        };
        format!("target/{directory}/{}", self.program)
    }

    /// The manifest of [`FEATURES`]: a dependency on every crate the
    /// program links with the release's features, none by default, each
    /// under a name of its own, a member by its path and a registry's at
    /// its very version.
    #[must_use]
    pub fn features_manifest(&self) -> String {
        let mut text = format!(
            "# The features the release's one cargo invocation turned on in each crate\n\
             # {program} links: cargo unifies a crate's features across what one\n\
             # invocation builds, and building this crate with {package} resolves\n\
             # them as the release resolved them. No code.\n\
             [package]\n\
             name = \"{FEATURES}\"\n\
             version = \"0.0.0\"\n\
             edition = \"2024\"\n\
             license = \"{SHELL}\"\n\
             publish = false\n\
             \n\
             [lib]\n\
             path = \"lib.rs\"\n\
             \n\
             [dependencies]\n",
            program = self.program,
            package = self.package,
        );
        for pinned in &self.pinned {
            let Compiled {
                name,
                version,
                member,
            } = &pinned.of;
            let features = pinned
                .features
                .iter()
                .map(|feature| toml_string(feature))
                .collect::<Vec<_>>()
                .join(", ");
            let place = member.as_ref().map_or_else(
                || format!("version = \"={version}\""),
                |directory| format!("path = {}", toml_string(&format!("../{directory}"))),
            );
            let _ = writeln!(
                text,
                "{} = {{ package = \"{name}\", {place}, default-features = false, features = [{features}] }}",
                alias(name, version)
            );
        }
        text
    }

    /// `BUILDING`, the recipe of the source of `commit`'s release of
    /// `version`.
    #[must_use]
    pub fn building(&self, commit: &str, version: &str) -> String {
        let system = if self.system.is_empty() {
            String::new()
        } else {
            format!(
                ", and the system libraries the build scripts of {} find\n\
                 through pkg-config",
                self.system.iter().cloned().collect::<Vec<_>>().join(", ")
            )
        };
        let installed = match &self.directory {
            Some(directory) => format!(
                "A system holds it as /{directory}/{program}; the data its crate's\n\
                 manifest names ([package.metadata.atomos] data) lies in the\n\
                 crate's directory, and the manifest says where a system holds it.\n",
                program = self.program,
            ),
            None => "No system holds it: it is a tool of the build.\n".to_owned(),
        };
        format!(
            "The complete corresponding source of {program}, the program of the\n\
             package {package}, as atomos {version} carries it: commit\n\
             {commit}. It is conveyed under {SHELL}\n\
             (LICENSES/{SHELL}.txt); each crate names its own licence in its\n\
             manifest.\n\
             \n\
             What it holds:\n\
             - every crate of the atomos workspace the program is built from,\n\
             \x20 whole, each manifest without its development dependencies, which\n\
             \x20 only its tests link;\n\
             - every crate of crates.io it is built from, in {VENDOR}/, as cargo\n\
             \x20 vendor lays them;\n\
             - the workspace's manifest of those crates, its lock of them, its\n\
             \x20 toolchain (rust-toolchain.toml) and its configuration\n\
             \x20 ({CONFIG}), which reads the crates from {VENDOR}/ and states\n\
             \x20 the commit the program names;\n\
             - {FEATURES}/, a crate of no code that turns on in each crate the\n\
             \x20 program links the features the release turned on in it, where\n\
             \x20 cargo unified them with the other programs it built.\n\
             \n\
             To build it, offline, in this directory:\n\
             \n\
             {PROMPT}{command}\n\
             \n\
             The program is then {built}.\n\
             {installed}\
             \n\
             Left out, as the GPL, version 2, section 3 allows: the compiler and\n\
             cargo, the release rust-toolchain.toml names, the C library and the\n\
             kernel{system}.\n",
            program = self.program,
            package = self.package,
            command = self.recipe().join(" "),
            built = self.built(),
        )
    }
}

/// The name of the source of `program` in a release of `version`.
#[must_use]
pub fn file_name(program: &str, version: &str) -> String {
    format!("{program}-{version}{SUFFIX}")
}

/// The name [`FEATURES`] depends on the crate `name` of `version` by: the
/// two joined, each character a name may not hold an underscore, so that
/// two versions of one crate are two dependencies.
fn alias(name: &str, version: &str) -> String {
    let version: String = version
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '_'
            }
        })
        .collect();
    format!("{name}-{version}")
}

/// Why the programs a release owes a source of, or a source, could not be
/// told or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Cargo could not say the workspace's graph or its members.
    #[error(transparent)]
    Graph(#[from] metadata::Error),
    /// The release set could not be read.
    #[error(transparent)]
    Set(#[from] set::Unread),
    /// A program could not be started or waited for.
    #[error(transparent)]
    Program(#[from] process::Error),
    /// Git could not answer.
    #[error(transparent)]
    Git(#[from] repository::Error),
    /// Cargo refused.
    #[error("{asked} failed: {said}")]
    Refused {
        /// What was asked.
        asked: String,
        /// What it said, its last lines.
        said: String,
    },
    /// Cargo's tree is not in its form.
    #[error("cargo tree's answer is not in its form")]
    Tree(#[from] atomos_cargo::tree::Unrowed),
    /// The program's package is not in the release's cargo tree.
    #[error(
        "{package} builds {program}, which the release set carries, and the release's cargo tree does not hold it"
    )]
    Untreed {
        /// The program.
        program: String,
        /// Its package.
        package: String,
    },
    /// A file of the source could not be read, made or written.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// A file the source would hold is a symbolic link.
    #[error(
        "{path} is a symbolic link, and the source of a program holds files alone: make it the file it names"
    )]
    Link {
        /// It, from the workspace's root.
        path: String,
    },
    /// A manifest of the commit is no TOML.
    #[error("{path} cannot be read as a manifest: {why}")]
    Manifest {
        /// It, from the workspace's root.
        path: String,
        /// Why.
        why: String,
    },
    /// A manifest of the workspace is not of the form the source rewrites.
    #[error(
        "{path} names its members in no list `members = [ ... ]` of [workspace] the source can name its own crates in: write the list on lines of its own"
    )]
    Unmembered {
        /// It.
        path: String,
    },
    /// The configuration names a source of crates already.
    #[error(
        "{CONFIG} names a source of crates, or is no TOML once the vendored crates and the revision are joined to it, and the source of a program names its vendored crates in the registry's place: make it name none"
    )]
    Sourced,
    /// A lock cargo pruned names a crate the commit's does not.
    #[error(
        "the lock of {program}'s source names {package}, which the commit's lock does not: its source would build other crates than the release"
    )]
    Relocked {
        /// The program.
        program: String,
        /// The crate, as the lock pins it.
        package: String,
    },
    /// A lock could not be read.
    #[error("{which} could not be read as a lock")]
    Lock {
        /// Which.
        which: String,
        /// Why.
        #[source]
        source: atomos_cargo_workspace::Error,
    },
    /// A tar archive could not be written.
    #[error("{} could not be written as a tar archive", path.display())]
    Archive {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_archive::tar::Error,
    },
}

/// The error of `path`, which could not be written.
fn unwritten(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
    move |source| Error::Unwritten {
        path: path.to_owned(),
        source,
    }
}

/// Every program of the release set of `commit`, in the repository at
/// `root`, conveyed under GPL-2.0-only, read from the commit by Git alone --
/// the signing lane holds no checkout of it: the licence the program's
/// manifest declares it conveyed under (`[package.metadata.atomos]`'s
/// `licence`, which the `deps` stage holds to its graph), or its crate's
/// own (`license`, the workspace's where it inherits it), as the `deps`
/// stage reads a program's. None where no crate of the commit is under that
/// licence, the release set then not read.
///
/// # Errors
///
/// Git could not list or read the commit's manifests, a manifest is no
/// TOML, or the release set could not be read.
pub fn owing(root: &Path, commit: &str) -> Result<Vec<set::Program>, Error> {
    let places: Vec<String> = repository::files(root, Some(commit))?
        .into_iter()
        .map(|(_, path)| path)
        .filter(|path| {
            path == "Cargo.toml"
                || path == set::TABLE
                || atomos_conformance::domains::in_crate(path)
                    .is_some_and(|krate| matches!(krate.within, "Cargo.toml" | "src/main.rs"))
        })
        .collect();
    let places: Vec<&str> = places.iter().map(String::as_str).collect();
    let tree = repository::committed(root, commit, &places)?;
    let workspace = match tree.file("Cargo.toml") {
        Some(bytes) => manifest_of("Cargo.toml", bytes)?,
        None => toml::Table::new(),
    };
    let inherited = workspace
        .get("workspace")
        .and_then(|table| table.get("package"))
        .and_then(|table| table.get("license"))
        .and_then(toml::Value::as_str);
    let mut under = BTreeSet::new();
    for (path, bytes) in tree.under(&["crates/"]) {
        if atomos_conformance::domains::in_crate(path)
            .is_none_or(|krate| krate.within != "Cargo.toml")
        {
            continue;
        }
        if let Some((name, licence)) = licensed(&manifest_of(path, bytes)?, inherited)
            && licence == SHELL
        {
            under.insert(name);
        }
    }
    if under.is_empty() {
        return Ok(Vec::new());
    }
    Ok(set::of(&tree)?
        .into_iter()
        .filter(|program| under.contains(&program.package))
        .collect())
}

/// The manifest at `path`, of `bytes`, read as TOML.
fn manifest_of(path: &str, bytes: &[u8]) -> Result<toml::Table, Error> {
    std::str::from_utf8(bytes)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|text| toml::from_str(text).map_err(|error| atomos_error::said(&error)))
        .map_err(|why| Error::Manifest {
            path: path.to_owned(),
            why,
        })
}

/// The package `manifest` names and the licence its program is conveyed
/// under: the one `[package.metadata.atomos]` declares, or the crate's own
/// -- `license`, or `inherited`, the workspace's, where it says
/// `license.workspace = true`. None for a manifest of no package, or of no
/// licence.
#[must_use]
pub fn licensed(manifest: &toml::Table, inherited: Option<&str>) -> Option<(String, String)> {
    let package = manifest.get("package")?.as_table()?;
    let name = package.get("name")?.as_str()?;
    let declared = package
        .get("metadata")
        .and_then(|table| table.get("atomos"))
        .and_then(|table| table.get("licence"))
        .and_then(toml::Value::as_str);
    let own = match package.get("license") {
        Some(toml::Value::String(licence)) => Some(licence.as_str()),
        Some(toml::Value::Table(table))
            if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) =>
        {
            inherited
        }
        _ => None,
    };
    Some((name.to_owned(), declared.or(own)?.to_owned()))
}

/// What the source of each program of `owing` holds, in the workspace at
/// `root` -- a checkout of the commit -- as cargo, asked as `cargo`,
/// resolves the release's invocation of the program's profile: none where
/// none is owed, nothing resolved.
///
/// # Errors
///
/// Cargo could not say the members, the graph or the release's trees, or
/// the release set could not be read.
pub fn owed(root: &Path, cargo: &Program, owing: &[set::Program]) -> Result<Vec<Owed>, Error> {
    if owing.is_empty() {
        return Ok(Vec::new());
    }
    let members = metadata::members(root, "the workspace", cargo)?;
    let released = set::of(&set::files(root)?)?;
    let graph = metadata::asked(root, "the workspace", cargo, None)?;
    let directory = PathBuf::from(&members.workspace_root);
    let mut owed = Vec::new();
    for program in owing {
        let together: Vec<set::Program> = released
            .iter()
            .filter(|other| other.profile == program.profile)
            .cloned()
            .collect();
        let invocation: Vec<&str> = set::packages(&together)
            .into_iter()
            .map(|(package, _)| package)
            .collect();
        let asked = Asked {
            root,
            cargo,
            invocation: &invocation,
        };
        owed.push(of(&asked, &graph, &directory, program)?);
    }
    Ok(owed)
}

/// Where a tree of the release's cargo invocation is asked: the workspace
/// at `root`, by `cargo`, of the packages of the invocation.
struct Asked<'a> {
    /// The workspace.
    root: &'a Path,
    /// Cargo.
    cargo: &'a Program,
    /// The packages of the invocation the program is built in.
    invocation: &'a [&'a str],
}

impl Asked<'_> {
    /// Every crate the invocation compiles along `edges`, for the release's
    /// platform, with the features cargo turned on in it: `name version` and
    /// the features, comma-separated.
    fn tree(&self, edges: &str) -> Result<BTreeMap<String, BTreeSet<String>>, Error> {
        let program = self
            .cargo
            .clone()
            .args([
                "tree",
                "--frozen",
                "--offline",
                "--prefix",
                "none",
                "--format",
                "{p}\t{f}",
                "--edges",
                edges,
                "--target",
                PLATFORM,
            ])
            .args(self.invocation.iter().flat_map(|package| ["-p", package]))
            .current_dir(self.root);
        let said = program.output(ASKED_WITHIN)?;
        if !said.exit.success() {
            return Err(refused(&program, &said.errors));
        }
        let mut crates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for row in atomos_cargo::tree::read(&String::from_utf8_lossy(&said.output))? {
            crates.entry(row.package).or_default().extend(
                row.features
                    .split(',')
                    .filter(|feature| !feature.is_empty())
                    .map(str::to_owned),
            );
        }
        Ok(crates)
    }
}

/// The refusal of `program`, which said `errors`: its last lines.
fn refused(program: &Program, errors: &[u8]) -> Error {
    Error::Refused {
        asked: program.said(),
        said: last_lines(errors),
    }
}

/// The last [`LAST_LINES`] lines of what a program said, `errors`: where
/// cargo says why it failed.
fn last_lines(errors: &[u8]) -> String {
    let errors = String::from_utf8_lossy(errors);
    let lines: Vec<&str> = errors.trim().lines().collect();
    lines[lines.len().saturating_sub(LAST_LINES)..].join("\n")
}

/// How many of a failed program's last lines a refusal carries.
const LAST_LINES: usize = 20;

/// What the source of `program` holds, its invocation `asked` of the
/// workspace whose graph is `graph` at `directory`.
fn of(
    asked: &Asked<'_>,
    graph: &Metadata,
    directory: &Path,
    program: &set::Program,
) -> Result<Owed, Error> {
    let untreed = || Error::Untreed {
        program: program.program.clone(),
        package: program.package.clone(),
    };
    let root = graph
        .packages
        .iter()
        .find(|package| graph.is_member(&package.id) && package.name == program.package)
        .ok_or_else(untreed)?;
    let built = asked.tree("normal,build")?;
    if !built.contains_key(&format!("{} {}", root.name, root.version)) {
        return Err(untreed());
    }
    let linked = asked.tree("normal,no-proc-macro")?;
    let compiled = |id: &str| -> Option<(Compiled, String)> {
        let package = graph.package(id)?;
        let key = format!("{} {}", package.name, package.version);
        let member = graph
            .is_member(id)
            .then(|| {
                Path::new(&package.manifest_path)
                    .parent()?
                    .strip_prefix(directory)
                    .ok()
                    .map(|within| within.display().to_string())
            })
            .flatten();
        Some((
            Compiled {
                name: package.name.clone(),
                version: package.version.clone(),
                member,
            },
            key,
        ))
    };
    let mut owed = Owed {
        program: program.program.clone(),
        package: program.package.clone(),
        profile: program.profile.clone(),
        directory: program.directory.clone(),
        compiled: BTreeSet::new(),
        pinned: BTreeSet::new(),
        system: BTreeSet::new(),
    };
    for id in reached(graph, &root.id, true) {
        let Some((crate_, key)) = compiled(id) else {
            continue;
        };
        // A crate of the workspace the graph reaches is held whether the
        // release's platform and features compile it or not: cargo reads
        // every one the lock names to resolve the program.
        let treed = built.contains_key(&key);
        if !treed && crate_.member.is_none() {
            continue;
        }
        if treed
            && graph.package(id).is_some_and(|package| {
                package.dependencies.iter().any(|declared| {
                    declared.kind.as_deref() == Some("build") && declared.name == "pkg-config"
                })
            })
        {
            owed.system.insert(crate_.name.clone());
        }
        owed.compiled.insert(crate_);
    }
    for id in reached(graph, &root.id, false) {
        let Some((crate_, key)) = compiled(id).filter(|_| id != root.id.as_str()) else {
            continue;
        };
        if let Some(features) = linked.get(&key) {
            owed.pinned.insert(Pinned {
                of: crate_,
                features: features.clone(),
            });
        }
    }
    Ok(owed)
}

/// Every package the package `root` of `graph` reaches, itself among them:
/// where `building`, along normal and build edges, procedural macros
/// among them -- what its build compiles, for any platform and feature --;
/// otherwise along normal edges to no procedural macro -- what it links.
fn reached<'a>(graph: &'a Metadata, root: &'a str, building: bool) -> BTreeSet<&'a str> {
    let mut reached = BTreeSet::from([root]);
    let mut waiting = vec![root];
    while let Some(id) = waiting.pop() {
        let edges = graph
            .resolve
            .nodes
            .iter()
            .filter(|node| node.id == id)
            .flat_map(|node| &node.deps);
        for edge in edges {
            let taken = if building {
                edge.is_built_in()
            } else {
                edge.dep_kinds
                    .iter()
                    .any(|declared| declared.kind.is_none())
                    && !graph
                        .package(&edge.pkg)
                        .is_some_and(Package::is_procedural_macro)
            };
            if taken && reached.insert(edge.pkg.as_str()) {
                waiting.push(edge.pkg.as_str());
            }
        }
    }
    reached
}

/// What a source is written of: the checkout at `root` of `commit`, the
/// release's `version`, the commit's time `epoch`, and the revision the
/// release `stated` (decision 0068), each variable and its value.
#[derive(Debug, Clone, Copy)]
pub struct Release<'a> {
    /// The checkout.
    pub root: &'a Path,
    /// The commit.
    pub commit: &'a str,
    /// The release's version.
    pub version: &'a str,
    /// The commit's time, in seconds since the epoch.
    pub epoch: u64,
    /// The revision stated.
    pub stated: &'a [(String, String)],
}

/// The source of `owed`, written into `out` as [`Owed::file`] names it,
/// laid out first under `work` and taken away once written, cargo asked as
/// `cargo`: its file's name.
///
/// # Errors
///
/// A file that could not be read or written, a symbolic link, a manifest
/// or configuration of another form, cargo's refusal, or a lock pruned to
/// another crate than the commit's.
pub fn written(
    release: &Release<'_>,
    owed: &Owed,
    cargo: &Program,
    (work, out): (&Path, &Path),
) -> Result<String, Error> {
    let file = owed.file(release.version);
    let stem = file.strip_suffix(".tar").unwrap_or(&file).to_owned();
    let laid = work.join(&stem);
    if laid.exists() {
        fs::remove_dir_all(&laid).map_err(unwritten(&laid))?;
    }
    fs::create_dir_all(&laid).map_err(unwritten(&laid))?;
    copied(release.root, owed, &laid)?;
    let features = laid.join(FEATURES);
    fs::create_dir_all(&features).map_err(unwritten(&features))?;
    put(
        &features.join("Cargo.toml"),
        owed.features_manifest().as_bytes(),
    )?;
    put(&features.join("lib.rs"), b"")?;
    vendored(cargo, &laid)?;
    held_to_the_commit(release.root, owed, &laid)?;
    let config = laid.join(CONFIG);
    let existing = match fs::read_to_string(&config) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(unwritten(&config)(error)),
    };
    let configured = configured(&existing, release.stated).ok_or(Error::Sourced)?;
    if let Some(parent) = config.parent() {
        fs::create_dir_all(parent).map_err(unwritten(parent))?;
    }
    put(&config, configured.as_bytes())?;
    put(
        &laid.join(RECIPE),
        owed.building(release.commit, release.version).as_bytes(),
    )?;
    let archive = out.join(&file);
    archived(&laid, &stem, release.epoch, &archive)?;
    fs::remove_dir_all(&laid).map_err(unwritten(&laid))?;
    Ok(file)
}

/// `bytes` written to `path`.
fn put(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    fs::write(path, bytes).map_err(unwritten(path))
}

/// The files of the workspace at `root` the source of `owed` holds, as its
/// index names them and its working tree holds them -- what the release
/// built --, laid into `laid`: each member's crate, its manifest without
/// its development dependencies; the workspace's manifest, its members
/// those; the lock, the toolchain, the configuration and the licences'
/// texts. An executable file is laid executable.
fn copied(root: &Path, owed: &Owed, laid: &Path) -> Result<(), Error> {
    let members: Vec<String> = owed
        .compiled
        .iter()
        .filter_map(|crate_| crate_.member.clone())
        .collect();
    let places: Vec<String> = members
        .iter()
        .map(|directory| format!("{directory}/"))
        .chain([LICENCES.to_owned()])
        .collect();
    for (_, path) in repository::files(root, None)? {
        let taken = ROOT_FILES.contains(&path.as_str())
            || places.iter().any(|place| path.starts_with(place.as_str()));
        if !taken {
            continue;
        }
        let from = root.join(&path);
        let metadata = fs::symlink_metadata(&from).map_err(unwritten(&from))?;
        if metadata.file_type().is_symlink() {
            return Err(Error::Link { path });
        }
        let mut bytes = fs::read(&from).map_err(unwritten(&from))?;
        if path == "Cargo.toml" {
            let text = String::from_utf8_lossy(&bytes);
            bytes = with_members(&text, &members)
                .filter(|rewritten| membered(rewritten, &members))
                .ok_or_else(|| Error::Unmembered { path: path.clone() })?
                .into_bytes();
        } else if members
            .iter()
            .any(|directory| path == format!("{directory}/Cargo.toml"))
        {
            bytes = undeveloped(&String::from_utf8_lossy(&bytes)).into_bytes();
        }
        let to = laid.join(&path);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(unwritten(parent))?;
        }
        put(&to, &bytes)?;
        let mode = if metadata.permissions().mode() & 0o111 == 0 {
            0o644
        } else {
            0o755
        };
        fs::set_permissions(&to, fs::Permissions::from_mode(mode)).map_err(unwritten(&to))?;
    }
    Ok(())
}

/// The workspace's manifest `text` with `members`, and [`FEATURES`], as
/// its members: the list `members = [ ... ]` of its `[workspace]`
/// replaced, every other line as it was. None where it has no such list.
#[must_use]
pub fn with_members(text: &str, members: &[String]) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut table = "";
    let mut start = None;
    for (at, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && !trimmed.starts_with("[[") {
            table = trimmed;
            continue;
        }
        if table == "[workspace]" && trimmed.starts_with("members") {
            let rest = trimmed.strip_prefix("members")?.trim_start();
            if rest.starts_with('=') {
                start = Some(at);
                break;
            }
        }
    }
    let start = start?;
    let end = (start..lines.len()).find(|at| lines[*at].trim_end().ends_with(']'))?;
    let mut written: Vec<String> = lines[..start]
        .iter()
        .map(|line| (*line).to_owned())
        .collect();
    written.push("members = [".to_owned());
    for member in members.iter().map(String::as_str).chain([FEATURES]) {
        written.push(format!("    {},", toml_string(member)));
    }
    written.push("]".to_owned());
    written.extend(lines[end + 1..].iter().map(|line| (*line).to_owned()));
    let mut joined = written.join("\n");
    joined.push('\n');
    Some(joined)
}

/// Whether the workspace's manifest `rewritten` reads as TOML whose
/// `[workspace]` names `members` and [`FEATURES`] as its members, and no
/// other.
fn membered(rewritten: &str, members: &[String]) -> bool {
    let Ok(read) = toml::from_str::<toml::Table>(rewritten) else {
        return false;
    };
    let named: Option<Vec<&str>> = read
        .get("workspace")
        .and_then(|table| table.get("members"))
        .and_then(toml::Value::as_array)
        .map(|list| list.iter().filter_map(toml::Value::as_str).collect());
    let expected: Vec<&str> = members
        .iter()
        .map(String::as_str)
        .chain([FEATURES])
        .collect();
    named == Some(expected)
}

/// A member's manifest `text` without its development dependencies: every
/// table whose header's first key is `dev-dependencies` (or
/// `dev_dependencies`), to the next table's header. A development
/// dependency is linked into the crate's tests, benchmarks and examples
/// alone, none of which the program is; it names crates the source does not
/// hold, which cargo would have to find to read the workspace.
#[must_use]
pub fn undeveloped(text: &str) -> String {
    let mut kept = String::new();
    let mut within = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('[') {
            let header = trimmed.trim_start_matches('[').trim_start();
            within = ["dev-dependencies", "dev_dependencies"]
                .iter()
                .any(|table| {
                    header
                        .strip_prefix(table)
                        .is_some_and(|rest| rest.trim_start().starts_with([']', '.']))
                });
        }
        if !within {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

/// The configuration `text` with the revision `stated` among its `[env]`,
/// in the place of any value it gives those variables, and the vendored
/// crates in the registry's place. None where it names a source of crates
/// itself, which the two cannot be joined with, or where what is joined is
/// no TOML.
#[must_use]
pub fn configured(text: &str, stated: &[(String, String)]) -> Option<String> {
    if text
        .lines()
        .any(|line| line.trim_start().starts_with("[source"))
    {
        return None;
    }
    let mut variables = String::new();
    for (name, value) in stated {
        let _ = writeln!(variables, "{name} = {}", toml_string(value));
    }
    let mut configured = String::new();
    let mut placed = false;
    let mut table = "";
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            table = trimmed;
        }
        let restated = table == "[env]"
            && trimmed.split_once('=').is_some_and(|(key, _)| {
                stated
                    .iter()
                    .any(|(name, _)| key.trim().trim_matches('"') == name)
            });
        if restated {
            continue;
        }
        configured.push_str(line);
        configured.push('\n');
        if !placed && line.trim() == "[env]" {
            configured.push_str(&variables);
            placed = true;
        }
    }
    if !placed && !variables.is_empty() {
        let _ = write!(configured, "\n[env]\n{variables}");
    }
    let _ = write!(
        configured,
        "\n# The crates of crates.io, from the source's own {VENDOR}/.\n\
         [source.{REGISTRY}]\n\
         replace-with = \"{VENDORED}\"\n\
         \n\
         [source.{VENDORED}]\n\
         directory = \"{VENDOR}\"\n"
    );
    toml::from_str::<toml::Table>(&configured).ok()?;
    Some(configured)
}

/// The crates of a registry the workspace laid at `laid` builds, laid into
/// its [`VENDOR`] by `cargo vendor` from the machine's own, offline, as the
/// machine's configuration names them -- cargo pruning its lock to them.
fn vendored(cargo: &Program, laid: &Path) -> Result<(), Error> {
    let program = cargo
        .clone()
        .args([
            "vendor",
            "--quiet",
            "--offline",
            "--respect-source-config",
            "--versioned-dirs",
            VENDOR,
        ])
        .current_dir(laid);
    let said = program.output(VENDORED_WITHIN)?;
    if said.exit.success() {
        Ok(())
    } else {
        Err(refused(&program, &said.errors))
    }
}

/// The lock cargo pruned in `laid` held to the commit's at `root`: every
/// crate of a registry it pins, pinned there at the same version and
/// checksum, and every other a crate of the source.
fn held_to_the_commit(root: &Path, owed: &Owed, laid: &Path) -> Result<(), Error> {
    let lock =
        |directory: &Path, which: &str| -> Result<atomos_cargo_workspace::lock::Lock, Error> {
            let path = directory.join("Cargo.lock");
            let text = fs::read_to_string(&path).map_err(unwritten(&path))?;
            atomos_cargo_workspace::lock::read(&text).map_err(|source| Error::Lock {
                which: which.to_owned(),
                source,
            })
        };
    let commit = lock(root, "the commit's Cargo.lock")?;
    let pinned: BTreeSet<String> = commit
        .packages
        .iter()
        .map(atomos_cargo_workspace::lock::Package::pinned)
        .collect();
    let members: BTreeSet<&str> = owed
        .compiled
        .iter()
        .filter(|crate_| crate_.member.is_some())
        .map(|crate_| crate_.name.as_str())
        .chain([FEATURES])
        .collect();
    for package in lock(laid, "the source's Cargo.lock")?.packages {
        let ours = package.source.is_none() && members.contains(package.name.as_str());
        if !ours && !pinned.contains(&package.pinned()) {
            return Err(Error::Relocked {
                program: owed.program.clone(),
                package: package.pinned(),
            });
        }
    }
    Ok(())
}

/// The directory `laid` written as the tar archive `archive`, every member
/// below `stem`: in the order of their names, owned by 0/0, dated `epoch`,
/// a directory and an executable file of mode 0755, every other file 0644.
fn archived(laid: &Path, stem: &str, epoch: u64, archive: &Path) -> Result<(), Error> {
    let mut entries: BTreeMap<String, (PathBuf, bool)> = BTreeMap::new();
    entries_below(laid, "", &mut entries)?;
    let file = fs::File::create(archive).map_err(unwritten(archive))?;
    let mut writer = Writer::new(BufWriter::new(file), Format::Pax);
    let failed = |source| Error::Archive {
        path: archive.to_owned(),
        source,
    };
    let mtime = i64::try_from(epoch).unwrap_or(i64::MAX);
    let top = format!("{stem}/");
    let mut header = Header::directory(top.as_bytes());
    header.mtime = mtime;
    writer.put(&header, &mut io::empty()).map_err(failed)?;
    for (relative, (path, directory)) in &entries {
        if *directory {
            let name = format!("{stem}/{relative}/");
            let mut header = Header::directory(name.as_bytes());
            header.mtime = mtime;
            writer.put(&header, &mut io::empty()).map_err(failed)?;
            continue;
        }
        let name = format!("{stem}/{relative}");
        let metadata = fs::metadata(path).map_err(unwritten(path))?;
        let mut header = Header::file(name.as_bytes(), metadata.len());
        header.mtime = mtime;
        header.mode = if metadata.permissions().mode() & 0o111 == 0 {
            0o644
        } else {
            0o755
        };
        let mut data = fs::File::open(path).map_err(unwritten(path))?;
        writer.put(&header, &mut data).map_err(failed)?;
    }
    let mut written = writer.finish().map_err(failed)?;
    written.flush().map_err(unwritten(archive))
}

/// Every file and directory below `directory`, by its path from the laid
/// directory (`within` its own), into `entries`: whether each is a
/// directory. A symbolic link is refused.
fn entries_below(
    directory: &Path,
    within: &str,
    entries: &mut BTreeMap<String, (PathBuf, bool)>,
) -> Result<(), Error> {
    for entry in fs::read_dir(directory).map_err(unwritten(directory))? {
        let entry = entry.map_err(unwritten(directory))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let relative = if within.is_empty() {
            name
        } else {
            format!("{within}/{name}")
        };
        let kind = entry.file_type().map_err(unwritten(&entry.path()))?;
        if kind.is_symlink() {
            return Err(Error::Link { path: relative });
        }
        entries.insert(relative.clone(), (entry.path(), kind.is_dir()));
        if kind.is_dir() {
            entries_below(&entry.path(), &relative, entries)?;
        }
    }
    Ok(())
}

/// Why a release that carries a program under GPL-2.0-only is not made or
/// not signed: its source is not beside it, or not the program's.
#[derive(Debug, thiserror::Error)]
pub enum Unsourced {
    /// What the release owes could not be told.
    #[error(
        "the programs the release carries under {SHELL} could not be told from its commit: fetch the commit into the repository the signer reads"
    )]
    Untold(#[source] Box<Error>),
    /// The source is not in the release.
    #[error(
        "the release carries {program}, conveyed under {SHELL}, and its SHA256SUMS lists no {file}, its complete corresponding source, beside it (the GPL, version 2, section 3): build the release with the commit's own `cargo xtask release build`, which writes the source and builds the program from it"
    )]
    Missing {
        /// The program.
        program: String,
        /// The file its list does not name.
        file: String,
    },
    /// The source could not be read as the archive it is.
    #[error(
        "{file} could not be read as the tar archive of {program}'s source: build the release anew"
    )]
    Unread {
        /// The file.
        file: String,
        /// The program.
        program: String,
        /// Why.
        #[source]
        why: Unpacked,
    },
    /// Rustup's home is no absolute path.
    #[error(
        "rustup's home, {}, is no absolute path, and {program}'s source is built in a directory of its own with the toolchain rustup keeps there: set RUSTUP_HOME, or HOME, to an absolute path",
        rustup.display()
    )]
    Rustless {
        /// The program.
        program: String,
        /// The home named.
        rustup: PathBuf,
    },
    /// The source's recipe is another.
    #[error(
        "{file}'s recipe says `{found}`, not `{expected}`, the command with the profile and features the release set names: build the release anew"
    )]
    Recipe {
        /// The file.
        file: String,
        /// What it says, word by word joined.
        found: String,
        /// What it should say.
        expected: String,
    },
    /// The source lacks a crate the build compiles.
    #[error(
        "{file} holds no {name} {version}, which {program}'s build compiles ({manifest} is not there): build the release anew"
    )]
    Lacks {
        /// The file.
        file: String,
        /// The program.
        program: String,
        /// The crate's name.
        name: String,
        /// Its version.
        version: String,
        /// Where its manifest would be.
        manifest: String,
    },
    /// The source turns on other features than the release.
    #[error(
        "{file}'s {FEATURES}/Cargo.toml turns on other features than the release's cargo invocation did in the crates {program} links: build the release anew"
    )]
    Features {
        /// The file.
        file: String,
        /// The program.
        program: String,
    },
    /// The program could not be built from its source.
    #[error(
        "{program} could not be built from {file} alone, offline, by its recipe: {why}; mend what its source lacks, as cargo said, and build the release anew"
    )]
    Unbuilt {
        /// The program.
        program: String,
        /// The file.
        file: String,
        /// Why.
        why: String,
    },
}

/// Whether the release of `version` built from `commit`, of the repository
/// at `root`, lists among `listed` -- its `SHA256SUMS` -- the source of every
/// program of its set conveyed under GPL-2.0-only ([`owing`]): the
/// condition the signing lane holds a release to, where it holds the
/// build's list and statement alone. Its build ([`written`] in `release
/// build`) proved each such source to build the program ([`proved`]) before
/// it listed it, and the signature covers the list.
///
/// # Errors
///
/// [`Unsourced`]: what the release owes could not be told, or a source is
/// not listed.
pub fn listed(root: &Path, commit: &str, version: &str, listed: &[Entry]) -> Result<(), Unsourced> {
    let owing = owing(root, commit).map_err(|error| Unsourced::Untold(Box::new(error)))?;
    for program in &owing {
        let file = file_name(&program.program, version);
        if !listed.iter().any(|entry| entry.name == file) {
            return Err(Unsourced::Missing {
                program: program.program.clone(),
                file,
            });
        }
    }
    Ok(())
}

/// The source at `path`, named `file`, of `owed`, unpacked into a directory
/// of its own the machine's temporary directory holds, and held: its recipe,
/// every crate its build compiles, the release's features, and its build by
/// the recipe alone ([`built_from`]), the toolchain from `rustup`, rustup's
/// home.
///
/// # Errors
///
/// [`Unsourced`]: why it is not the program's source.
pub fn proved(owed: &Owed, path: &Path, file: &str, rustup: &Path) -> Result<(), Unsourced> {
    let unread = |why: Unpacked| Unsourced::Unread {
        file: file.to_owned(),
        program: owed.program.clone(),
        why,
    };
    let own = tempfile::Builder::new()
        .prefix("atomos-source-")
        .tempdir()
        .map_err(|source| unread(Unpacked::Scratch(source)))?;
    let stem = file.strip_suffix(".tar").unwrap_or(file);
    let laid = own.path().join(stem);
    unpacked(path, stem, &laid).map_err(unread)?;
    built_from(owed, file, &laid, rustup)
}

/// The caller's variables the build of a source is handed, and no other:
/// the path, where cargo, the compiler and the C compiler are found, and
/// the directory of temporary files.
pub const HANDED: [&str; 2] = ["PATH", "TMPDIR"];

/// The source of `owed`, named `file`, unpacked at `laid`, held: its
/// recipe, every crate its build compiles, the release's features, and its
/// build by the recipe alone, offline -- in an environment of the caller's
/// [`HANDED`] alone and homes of nothing made beside it, in `laid`'s parent,
/// the toolchain from `rustup`, rustup's home --, refused where a cargo
/// configuration above it would be read too.
///
/// # Errors
///
/// [`Unsourced`]: why it is not the program's source.
pub fn built_from(owed: &Owed, file: &str, laid: &Path, rustup: &Path) -> Result<(), Unsourced> {
    // Cargo runs in the unpacked directory, where a relative home would
    // name nothing of the machine's.
    if !rustup.is_absolute() {
        return Err(Unsourced::Rustless {
            program: owed.program.clone(),
            rustup: rustup.to_owned(),
        });
    }
    let recipe = fs::read_to_string(laid.join(RECIPE)).unwrap_or_default();
    let found: Vec<&str> = recipe
        .lines()
        .find_map(|line| line.strip_prefix(PROMPT))
        .map_or_else(Vec::new, |command| command.split(' ').collect());
    let expected = owed.recipe();
    if found != expected {
        return Err(Unsourced::Recipe {
            file: file.to_owned(),
            found: found.join(" "),
            expected: expected.join(" "),
        });
    }
    if let Some(lacking) = owed
        .compiled
        .iter()
        .find(|crate_| !laid.join(crate_.manifest()).is_file())
    {
        return Err(Unsourced::Lacks {
            file: file.to_owned(),
            program: owed.program.clone(),
            name: lacking.name.clone(),
            version: lacking.version.clone(),
            manifest: lacking.manifest(),
        });
    }
    let pinned = fs::read_to_string(laid.join(FEATURES).join("Cargo.toml")).unwrap_or_default();
    if pinned != owed.features_manifest() {
        return Err(Unsourced::Features {
            file: file.to_owned(),
            program: owed.program.clone(),
        });
    }
    let unbuilt = |why: String| Unsourced::Unbuilt {
        program: owed.program.clone(),
        file: file.to_owned(),
        why,
    };
    if let Some(above) = configured_above(laid) {
        return Err(unbuilt(format!(
            "cargo would read {} too, a configuration above the directory it is unpacked in",
            above.display()
        )));
    }
    let home = laid.with_extension("home");
    let cargo_home = laid.with_extension("cargo-home");
    for made in [&home, &cargo_home] {
        fs::create_dir_all(made).map_err(|error| {
            unbuilt(format!(
                "{}: {}",
                made.display(),
                atomos_error::said(&error)
            ))
        })?;
    }
    let mut environment: Vec<(String, std::ffi::OsString)> = HANDED
        .iter()
        .filter_map(|name| Some(((*name).to_owned(), std::env::var_os(name)?)))
        .collect();
    environment.extend([
        ("HOME".to_owned(), home.into_os_string()),
        ("CARGO_HOME".to_owned(), cargo_home.into_os_string()),
        ("RUSTUP_HOME".to_owned(), rustup.as_os_str().to_owned()),
        (
            "CARGO_TARGET_DIR".to_owned(),
            laid.join("target").into_os_string(),
        ),
        ("CARGO_NET_OFFLINE".to_owned(), "true".into()),
    ]);
    let program = Program::new(&expected[0])
        .args(&expected[1..])
        .current_dir(laid)
        .environment(environment);
    let said = program
        .output(BUILT_WITHIN)
        .map_err(|error| unbuilt(atomos_error::said(&error)))?;
    if !said.exit.success() {
        return Err(unbuilt(last_lines(&said.errors)));
    }
    if !laid.join(owed.built()).is_file() {
        return Err(unbuilt(format!("it left no {}", owed.built())));
    }
    Ok(())
}

/// The first cargo configuration a directory above `laid` holds, which
/// cargo would read with the source's own.
fn configured_above(laid: &Path) -> Option<PathBuf> {
    laid.ancestors().skip(1).find_map(|directory| {
        ["config.toml", "config"]
            .iter()
            .map(|name| directory.join(".cargo").join(name))
            .find(|path| path.is_file())
    })
}

/// Why a source could not be unpacked.
#[derive(Debug, thiserror::Error)]
pub enum Unpacked {
    /// A file or directory could not be read, made or written.
    #[error("{} could not be read or made", path.display())]
    Io {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// No directory of its own could be made among the temporary files.
    #[error("no directory of its own could be made among the temporary files (TMPDIR)")]
    Scratch(#[source] io::Error),
    /// The archive is not a tar archive in its form.
    #[error("it is not a tar archive in its form")]
    Archive(#[from] atomos_archive_read::tar::Error),
    /// A member's name is refused, or not below the archive's directory.
    #[error("{name} is no name below the source's directory")]
    Named {
        /// The name, as the archive holds it.
        name: String,
        /// Why.
        #[source]
        source: atomos_archive::name::Refusal,
    },
    /// A member's name is not text.
    #[error("{name} is no name of text")]
    Untext {
        /// The name, as the archive holds it.
        name: String,
    },
    /// A member is neither a file nor a directory.
    #[error("{name} is neither a file nor a directory, and a source holds those alone")]
    Kind {
        /// The name, as the archive holds it.
        name: String,
    },
}

/// The error of `path`, which could not be read or made.
fn unmade(path: &Path) -> impl FnOnce(io::Error) -> Unpacked + '_ {
    move |source| Unpacked::Io {
        path: path.to_owned(),
        source,
    }
}

/// The tar archive at `path`, its members below `stem`, laid into `laid`:
/// its directories and files alone, each file of its mode.
fn unpacked(path: &Path, stem: &str, laid: &Path) -> Result<(), Unpacked> {
    let opened = fs::File::open(path).map_err(unmade(path))?;
    let named = |raw: &[u8]| String::from_utf8_lossy(raw).into_owned();
    let mut top = Some(
        Name::read(stem.as_bytes(), Form::Canonical, Bounds::default()).map_err(|source| {
            Unpacked::Named {
                name: stem.to_owned(),
                source,
            }
        })?,
    );
    let mut reader = atomos_archive_read::tar::Reader::new(io::BufReader::new(opened));
    fs::create_dir_all(laid).map_err(unmade(laid))?;
    while let Some(member) = reader.next_member()? {
        let name =
            Name::read_below_top(&member.name, &mut top).map_err(|source| Unpacked::Named {
                name: named(&member.name),
                source,
            })?;
        let Some(relative) = name.text() else {
            return Err(Unpacked::Untext {
                name: named(&member.name),
            });
        };
        let to = laid.join(relative);
        match member.kind {
            Kind::Directory => {
                fs::create_dir_all(&to).map_err(unmade(&to))?;
            }
            Kind::Regular => {
                if let Some(parent) = to.parent() {
                    fs::create_dir_all(parent).map_err(unmade(parent))?;
                }
                let mut written = fs::File::create(&to).map_err(unmade(&to))?;
                io::copy(&mut reader.data(), &mut written).map_err(unmade(&to))?;
                fs::set_permissions(&to, fs::Permissions::from_mode(member.mode & 0o777))
                    .map_err(unmade(&to))?;
            }
            _ => {
                return Err(Unpacked::Kind {
                    name: named(&member.name),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::io;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use atomos_archive::tar::{Format, Header, Kind, Writer};
    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;

    use super::{
        ASKED_WITHIN, Compiled, FEATURES, Owed, Pinned, RECIPE, Release, Unsourced, VENDOR,
        built_from, configured, listed, owed, owing, proved, undeveloped, unpacked, with_members,
        written,
    };
    use crate::process::Program;
    use crate::release::sums::{Digest, Entry, Sums};

    /// A crate of a case: its name, version and directory, where it is a
    /// member.
    fn crate_of(name: &str, version: &str, member: Option<&str>) -> Compiled {
        Compiled {
            name: name.to_owned(),
            version: version.to_owned(),
            member: member.map(str::to_owned),
        }
    }

    /// A program of a case, of `profile`, linking `pinned`.
    fn owed_of(profile: &str, pinned: &[(Compiled, &[&str])]) -> Owed {
        Owed {
            program: "aosh".to_owned(),
            package: "atomos-aosh".to_owned(),
            profile: profile.to_owned(),
            directory: Some("usr/bin".to_owned()),
            compiled: BTreeSet::new(),
            pinned: pinned
                .iter()
                .map(|(of, features)| Pinned {
                    of: of.clone(),
                    features: features
                        .iter()
                        .map(|feature| (*feature).to_owned())
                        .collect(),
                })
                .collect(),
            system: BTreeSet::new(),
        }
    }

    #[test]
    fn a_source_is_named_after_its_program_and_release_and_built_with_the_set_s_profile() {
        // Specification: the release's files are named by what they are and
        // the release's version; the recipe is cargo from the lock, offline,
        // with the profile the release set names; the program is where
        // cargo leaves that profile's.
        let release = owed_of("release", &[]);
        assert_eq!(
            release.file("0.1.0-nightly.20261222"),
            "aosh-0.1.0-nightly.20261222-source.tar"
        );
        assert!(crate::release::sums::valid_name(
            &release.file("0.1.0-nightly.20261222")
        ));
        assert_eq!(
            release.recipe().join(" "),
            "cargo build --locked --offline --profile release -p atomos-aosh -p release-features"
        );
        assert_eq!(release.built(), "target/release/aosh");
        // The dev profile's directory is cargo's `debug`.
        assert_eq!(
            owed_of("dev", &[]).built().split('/').collect::<Vec<_>>(),
            ["target", "debug", "aosh"]
        );
        assert_eq!(
            owed_of("release-compositor", &[]).built(),
            "target/release-compositor/aosh"
        );
        assert_eq!(
            crate_of("libc", "0.2.192", None).manifest(),
            "vendor/libc-0.2.192/Cargo.toml"
        );
        assert_eq!(
            crate_of("atomos-error", "0.1.0", Some("crates/atomos-error")).manifest(),
            "crates/atomos-error/Cargo.toml"
        );
    }

    #[test]
    fn the_features_crate_depends_on_every_linked_crate_with_the_release_s_features() {
        // Known answer: a member by its path, a registry's crate at its very
        // version, two versions of one crate under two names, no features
        // but the release's and none by default.
        let owed = owed_of(
            "release",
            &[
                (
                    crate_of("atomos-error", "0.1.0", Some("crates/atomos-error")),
                    &[],
                ),
                (crate_of("hashbrown", "0.15.5", None), &["default-hasher"]),
                (
                    crate_of("hashbrown", "0.17.2", None),
                    &["inline-more", "default-hasher"],
                ),
            ],
        );
        let manifest = owed.features_manifest();
        let dependencies = manifest
            .split_once("[dependencies]\n")
            .map(|(_, dependencies)| dependencies)
            .expect("a table of dependencies");
        assert_eq!(
            dependencies,
            "atomos-error-0_1_0 = { package = \"atomos-error\", path = \"../crates/atomos-error\", default-features = false, features = [] }\n\
             hashbrown-0_15_5 = { package = \"hashbrown\", version = \"=0.15.5\", default-features = false, features = [\"default-hasher\"] }\n\
             hashbrown-0_17_2 = { package = \"hashbrown\", version = \"=0.17.2\", default-features = false, features = [\"default-hasher\", \"inline-more\"] }\n"
        );
        let read: toml::Table = toml::from_str(&manifest).expect("TOML");
        assert_eq!(read["package"]["name"].as_str(), Some(FEATURES));
        assert_eq!(read["package"]["license"].as_str(), Some("GPL-2.0-only"));
        assert_eq!(read["lib"]["path"].as_str(), Some("lib.rs"));
    }

    #[test]
    fn a_member_s_manifest_keeps_all_but_its_development_dependencies() {
        // Partition: no table of them; one between two others; one of the
        // dotted form; cargo's other spelling; a table whose name only
        // begins so, kept.
        let plain = "[package]\nname = \"a\"\n\n[dependencies]\nb = 1\n";
        assert_eq!(undeveloped(plain), plain);
        assert_eq!(
            undeveloped(
                "[package]\nname = \"a\"\n[dev-dependencies]\nc = 1\n# why\nd = 2\n\n[lints]\nworkspace = true\n"
            ),
            "[package]\nname = \"a\"\n[lints]\nworkspace = true\n"
        );
        assert_eq!(
            undeveloped(
                "[dev-dependencies.c]\npath = \"x\"\n[ dev_dependencies ]\nd = 1\n[build-dependencies]\ne = 1\n"
            ),
            "[build-dependencies]\ne = 1\n"
        );
        assert_eq!(
            undeveloped("[dev-dependencies-of-mine]\nc = 1\n"),
            "[dev-dependencies-of-mine]\nc = 1\n"
        );
    }

    #[test]
    fn the_workspace_of_a_source_names_its_crates_and_the_features_crate_alone() {
        // Partition: a list over lines, a list on one line, a key of
        // another table of that name, no list at all.
        let members = ["crates/a".to_owned(), "crates/b".to_owned()];
        let written =
            "members = [\n    \"crates/a\",\n    \"crates/b\",\n    \"release-features\",\n]\n";
        assert_eq!(
            with_members(
                "# head\n[workspace]\nresolver = \"3\"\nmembers = [\n    \"crates/a\",\n    \"crates/z\",\n]\nexclude = [\"fuzz\"]\n",
                &members
            )
            .as_deref(),
            Some(format!("# head\n[workspace]\nresolver = \"3\"\n{written}exclude = [\"fuzz\"]\n").as_str())
        );
        assert_eq!(
            with_members("[workspace]\nmembers = [\"crates/z\"]\n", &members).as_deref(),
            Some(format!("[workspace]\n{written}").as_str())
        );
        assert_eq!(
            with_members(
                "[other]\nmembers = [\"x\"]\n[workspace]\nresolver = \"3\"\n",
                &members
            ),
            None
        );
        assert_eq!(with_members("[workspace]\nmembersx = 1\n", &members), None);
        let read: toml::Table = toml::from_str(
            &with_members(
                "[workspace]\nmembers = [\n  \"crates/z\", # why\n]\n",
                &members,
            )
            .expect("rewritten"),
        )
        .expect("TOML");
        assert_eq!(
            read["workspace"]["members"]
                .as_array()
                .expect("a list")
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>(),
            ["crates/a", "crates/b", "release-features"]
        );
    }

    #[test]
    fn a_source_s_configuration_reads_the_vendored_crates_and_states_the_revision() {
        // Partition: an `[env]` to join, one stating a revision already,
        // none, a source named already.
        let stated = [
            ("ATOMOS_COMMIT".to_owned(), "ab\"c".to_owned()),
            ("ATOMOS_COMMIT_DATE".to_owned(), "2026-12-22".to_owned()),
        ];
        let sourced = "\n# The crates of crates.io, from the source's own vendor/.\n\
                       [source.crates-io]\nreplace-with = \"vendored-sources\"\n\n\
                       [source.vendored-sources]\ndirectory = \"vendor\"\n";
        assert_eq!(
            configured("[alias]\nx = \"y\"\n[env]\nA = \"1\"\n", &stated).as_deref(),
            Some(
                format!(
                    "[alias]\nx = \"y\"\n[env]\nATOMOS_COMMIT = \"ab\\\"c\"\nATOMOS_COMMIT_DATE = \"2026-12-22\"\nA = \"1\"\n{sourced}"
                )
                .as_str()
            )
        );
        let alone = configured("", &stated).expect("configured");
        assert_eq!(
            alone,
            format!(
                "\n[env]\nATOMOS_COMMIT = \"ab\\\"c\"\nATOMOS_COMMIT_DATE = \"2026-12-22\"\n{sourced}"
            )
        );
        let read: toml::Table = toml::from_str(&alone).expect("TOML");
        assert_eq!(read["env"]["ATOMOS_COMMIT"].as_str(), Some("ab\"c"));
        let restated = configured("[env]\nATOMOS_COMMIT = \"old\"\n", &stated).expect("configured");
        let read: toml::Table = toml::from_str(&restated).expect("TOML");
        assert_eq!(read["env"]["ATOMOS_COMMIT"].as_str(), Some("ab\"c"));
        assert!(!restated.contains("old"));
        assert_eq!(
            configured("[source.mine]\ndirectory = \"x\"\n", &stated),
            None
        );
    }

    /// Git run in `directory` as the tests' committer; what it said.
    fn git_in(directory: &Path, arguments: &[&str]) -> String {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(directory)
            .env("GIT_AUTHOR_NAME", "atomos")
            .env("GIT_AUTHOR_EMAIL", "tests@atomos.invalid")
            .env("GIT_COMMITTER_NAME", "atomos")
            .env("GIT_COMMITTER_EMAIL", "tests@atomos.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-22T10:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-22T10:00:00Z")
            .timeout(Timeout::Answer)
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// `files`, each a path below `root` and its text, written.
    fn laid(root: &Path, files: &[(&str, &str)]) {
        for (path, text) in files {
            let path = root.join(path);
            fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
            fs::write(path, text).expect("written");
        }
    }

    /// A member of a tar archive: its name, its mode and, for a file, its
    /// bytes.
    type Member = (String, u32, Option<Vec<u8>>);

    /// A registry of the test's own below `directory`, of the one crate
    /// `standin-dep` 1.0.0 -- whose feature `loud` makes it say so -- laid
    /// as cargo's directory source, and a cargo home that puts it in
    /// crates.io's place: the home.
    fn registry(directory: &Path) -> PathBuf {
        let registry = directory.join("registry");
        let crate_directory = registry.join("standin-dep-1.0.0");
        laid(
            &crate_directory,
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = \"standin-dep\"\nversion = \"1.0.0\"\nedition = \"2021\"\nlicense = \"MIT\"\n\n[features]\nloud = []\n",
                ),
                (
                    "src/lib.rs",
                    "pub fn said() -> &'static str { if cfg!(feature = \"loud\") { \"LOUD\" } else { \"quiet\" } }\n",
                ),
            ],
        );
        fs::write(
            crate_directory.join(atomos_cargo::vendored::CHECKSUM_FILE),
            atomos_cargo::vendored::checksum_file(&"ab".repeat(32)),
        )
        .expect("written");
        let home = directory.join("cargo-home");
        laid(
            &home,
            &[(
                "config.toml",
                &format!(
                    "[source.crates-io]\nreplace-with = \"tests\"\n\n[source.tests]\ndirectory = \"{}\"\n",
                    registry.display()
                ),
            )],
        );
        home
    }

    /// A workspace of the test's own, as atomos's is laid, committed: the
    /// command line `atomos-cli`, which turns on the feature `loud` of the
    /// registry's crate `standin-dep`; a program under GPL-2.0-only,
    /// `standin` of `atomos-standin` -- licensed `licence` -- beside it in
    /// the release set, linking `atomos-standin-part` and `standin-dep`,
    /// and a crate its tests alone link; and its lock, from a registry of
    /// the test's own that cargo's home `home` puts in crates.io's place.
    /// Its root, its commit, and cargo asked there.
    fn workspace(directory: &Path, licence: &str) -> (PathBuf, String, Program) {
        let home = registry(directory);
        let root = directory.join("workspace");
        let toolchain = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../rust-toolchain.toml"
        ))
        .expect("the workspace's toolchain");
        let standin = format!(
            "[package]\nname = \"atomos-standin\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"{licence}\"\n\n\
             [[bin]]\nname = \"standin\"\npath = \"src/main.rs\"\n\n\
             [dependencies]\natomos-standin-part = {{ workspace = true }}\nstandin-dep = {{ workspace = true }}\n\n\
             [dev-dependencies]\natomos-standin-tests = {{ workspace = true }}\n"
        );
        laid(
            &root,
            &[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"3\"\nmembers = [\n    \"crates/atomos-cli\",\n    \"crates/atomos-standin\",\n    \"crates/atomos-standin-part\",\n    \"crates/atomos-standin-tests\",\n]\n\n\
                     [workspace.dependencies]\natomos-standin-part = { path = \"crates/atomos-standin-part\", version = \"0.1.0\" }\n\
                     atomos-standin-tests = { path = \"crates/atomos-standin-tests\", version = \"0.1.0\" }\n\
                     standin-dep = \"1.0.0\"\n",
                ),
                ("rust-toolchain.toml", &toolchain),
                (".cargo/config.toml", "[env]\nSTANDIN = \"1\"\n"),
                ("LICENSES/GPL-2.0-only.txt", "The GPL, version 2.\n"),
                (
                    "crates/atomos-cli/Cargo.toml",
                    "[package]\nname = \"atomos-cli\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\n\n\
                     [[bin]]\nname = \"atomos\"\npath = \"src/main.rs\"\n\n\
                     [dependencies]\nstandin-dep = { workspace = true, features = [\"loud\"] }\n",
                ),
                (
                    "crates/atomos-cli/src/main.rs",
                    "fn main() { let _ = standin_dep::said(); }\n",
                ),
                ("crates/atomos-standin/Cargo.toml", &standin),
                (
                    "crates/atomos-standin/src/main.rs",
                    "fn main() { println!(\"{} {}\", atomos_standin_part::part(), standin_dep::said()); }\n",
                ),
                (
                    "crates/atomos-standin-part/Cargo.toml",
                    "[package]\nname = \"atomos-standin-part\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT OR Apache-2.0\"\n",
                ),
                (
                    "crates/atomos-standin-part/src/lib.rs",
                    "pub fn part() -> &'static str { \"part\" }\n",
                ),
                ("crates/atomos-standin-part/tools/run", "#!/bin/true\n"),
                (
                    "crates/atomos-standin-tests/Cargo.toml",
                    "[package]\nname = \"atomos-standin-tests\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\n",
                ),
                ("crates/atomos-standin-tests/src/lib.rs", ""),
                (
                    "crates/atomos-programs/programs.tsv",
                    "standin\tatomos-standin\tusr/bin\trelease\tbeside\n",
                ),
            ],
        );
        fs::set_permissions(
            root.join("crates/atomos-standin-part/tools/run"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("made executable");
        let cargo = Program::cargo().env("CARGO_HOME", &home);
        let said = cargo
            .clone()
            .args(["generate-lockfile", "--offline"])
            .current_dir(&root)
            .output(ASKED_WITHIN)
            .expect("cargo ran");
        assert!(
            said.exit.success(),
            "{}",
            String::from_utf8_lossy(&said.errors)
        );
        atomos_testkit::repository::made(&root, &["--initial-branch=main"]);
        git_in(&root, &["add", "--all"]);
        git_in(&root, &["commit", "--quiet", "--message", "a release"]);
        let commit = git_in(&root, &["rev-parse", "HEAD"]);
        (root, commit, cargo)
    }

    /// The members of the tar archive at `path`, each its name and its
    /// mode, with a regular file's text.
    fn members_of(path: &Path) -> Vec<Member> {
        let mut reader =
            atomos_archive_read::tar::Reader::new(fs::File::open(path).expect("opened"));
        let mut members = Vec::new();
        while let Some(member) = reader.next_member().expect("a member") {
            let data = (member.kind == Kind::Regular)
                .then(|| reader.contents(member.size).expect("its data"));
            members.push((
                String::from_utf8(member.name).expect("a name of text"),
                member.mode,
                data,
            ));
        }
        members
    }

    /// The tar archive at `path` written anew from `members`, each its
    /// name, its mode and, for a file, its bytes.
    fn rewritten(path: &Path, members: &[Member]) {
        let mut writer = Writer::new(fs::File::create(path).expect("made"), Format::Pax);
        for (name, mode, data) in members {
            let mut header = match data {
                Some(bytes) => Header::file(name.as_bytes(), bytes.len() as u64),
                None => Header::directory(name.as_bytes()),
            };
            header.mode = *mode;
            let mut read: Box<dyn io::Read> = match data {
                Some(bytes) => Box::new(bytes.as_slice()),
                None => Box::new(io::empty()),
            };
            writer.put(&header, &mut read).expect("written");
        }
        writer.finish().expect("finished");
    }

    /// The list of sums of every file in `directory`, as a build lists its
    /// artefacts.
    fn listing(directory: &Path) -> Vec<Entry> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(directory).expect("read") {
            let entry = entry.expect("an entry");
            entries.push(Entry {
                name: entry.file_name().to_string_lossy().into_owned(),
                digest: Digest::of_file(&entry.path()).expect("summed"),
            });
        }
        Sums::of(entries).expect("a list").entries().to_vec()
    }

    /// Whether the members of `standin`'s source of `commit` are what it
    /// owes: every crate and file its build needs, of their modes, and
    /// nothing of what neither the program nor its build needs.
    fn holds_what_it_owes(members: &[Member], commit: &str) {
        let names: Vec<&str> = members.iter().map(|(name, _, _)| name.as_str()).collect();
        let top = "standin-0.1.0-source/";
        for path in [
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            "LICENSES/GPL-2.0-only.txt",
            RECIPE,
            "release-features/Cargo.toml",
            "release-features/lib.rs",
            "crates/atomos-standin/src/main.rs",
            "crates/atomos-standin-part/src/lib.rs",
            "vendor/standin-dep-1.0.0/src/lib.rs",
            "vendor/standin-dep-1.0.0/.cargo-checksum.json",
        ] {
            assert!(
                names.contains(&format!("{top}{path}").as_str()),
                "{path}: {names:?}"
            );
        }
        // What neither the program nor its build needs stays out: the
        // command line, and the crate its tests alone link.
        assert!(
            !names
                .iter()
                .any(|name| name.contains("atomos-cli") || name.contains("standin-tests")),
            "{names:?}"
        );
        let text = |name: &str| -> String {
            members
                .iter()
                .find(|(member, _, _)| member == &format!("{top}{name}"))
                .and_then(|(_, _, data)| data.clone())
                .map(|bytes| String::from_utf8(bytes).expect("text"))
                .expect("a file")
        };
        assert!(!text("crates/atomos-standin/Cargo.toml").contains("dev-dependencies"));
        assert!(text(".cargo/config.toml").contains(&format!("ATOMOS_COMMIT = \"{commit}\"")));
        assert!(
            text(RECIPE).contains(
                "\n$ cargo build --locked --offline --profile release -p atomos-standin -p release-features\n"
            ),
            "{}",
            text(RECIPE)
        );
        let lock = text("Cargo.lock");
        assert!(!lock.contains("atomos-cli") && lock.contains("name = \"release-features\""));
        for (name, mode, _) in members {
            let expected = if name.ends_with('/') || name.ends_with("tools/run") {
                0o755
            } else {
                0o644
            };
            assert_eq!(*mode, expected, "{name}");
        }
    }

    /// Verifies: the GPL, version 2, section 3 (the coordinator's ruling of
    /// 2026-12-31). Technique: a stand-in of atomos's workspace, a program
    /// under GPL-2.0-only in its release set, its source written and built
    /// by its recipe from the archive alone, offline, with a cargo home of
    /// nothing, and breakers of the source. Oracle: section 3 and its
    /// exception -- the archive holds every crate the build compiles, its
    /// manifests and lock, and the one command that builds the program; the
    /// program so built says the feature the release's invocation turned
    /// on in a crate it shares with the command line (decision 0159).
    #[test]
    fn a_program_under_the_gpl_2_has_its_source_beside_it_which_builds_it_alone() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let (root, commit, cargo) = workspace(scratch.path(), "GPL-2.0-only");
        let owing = owing(&root, &commit).expect("told");
        let told: Vec<(&str, &str)> = owing
            .iter()
            .map(|program| (program.program.as_str(), program.package.as_str()))
            .collect();
        assert_eq!(told, [("standin", "atomos-standin")]);
        let resolved = owed(&root, &cargo, &owing).expect("resolved");
        let [owed] = resolved.as_slice() else {
            panic!("one program owes its source: {resolved:?}");
        };
        assert_eq!(
            (
                owed.program.as_str(),
                owed.package.as_str(),
                owed.profile.as_str()
            ),
            ("standin", "atomos-standin", "release")
        );
        assert_eq!(
            owed.compiled,
            BTreeSet::from([
                crate_of("atomos-standin", "0.1.0", Some("crates/atomos-standin")),
                crate_of(
                    "atomos-standin-part",
                    "0.1.0",
                    Some("crates/atomos-standin-part")
                ),
                crate_of("standin-dep", "1.0.0", None),
            ])
        );
        // The command line's feature, unified into the release's invocation.
        assert_eq!(
            owed.pinned,
            BTreeSet::from([
                Pinned {
                    of: crate_of(
                        "atomos-standin-part",
                        "0.1.0",
                        Some("crates/atomos-standin-part")
                    ),
                    features: BTreeSet::new(),
                },
                Pinned {
                    of: crate_of("standin-dep", "1.0.0", None),
                    features: BTreeSet::from(["loud".to_owned()]),
                },
            ])
        );
        let build = scratch.path().join("build");
        let work = scratch.path().join("work");
        fs::create_dir_all(&build).expect("made");
        fs::create_dir_all(&work).expect("made");
        let stated = [("ATOMOS_COMMIT".to_owned(), commit.clone())];
        let release = Release {
            root: &root,
            commit: &commit,
            version: "0.1.0",
            epoch: 1_766_397_600,
            stated: &stated,
        };
        let file = written(&release, owed, &cargo, (&work, &build)).expect("written");
        assert_eq!(file, "standin-0.1.0-source.tar");
        assert_eq!(
            fs::read_dir(&work).expect("read").count(),
            0,
            "laid out and taken away"
        );
        let archive = build.join(&file);
        holds_what_it_owes(&members_of(&archive), &commit);
        // The same commit, the same bytes.
        let again = scratch.path().join("again");
        fs::create_dir_all(&again).expect("made");
        written(&release, owed, &cargo, (&work, &again)).expect("written again");
        assert_eq!(
            fs::read(&archive).expect("read"),
            fs::read(again.join(&file)).expect("read")
        );

        let rustup = crate::release::build::Homes::from_environment().rustup;
        proved(owed, &archive, &file, &rustup).expect("proved");
        listed(&root, &commit, "0.1.0", &listing(&build)).expect("listed");
        // Built by its recipe as the release built it: with the command
        // line's feature, which the program built alone would not have.
        let source = scratch.path().join("built").join("standin-0.1.0-source");
        unpacked(&archive, "standin-0.1.0-source", &source).expect("unpacked");
        built_from(owed, &file, &source, &rustup).expect("built");
        let said = Run::new(source.join(owed.built()))
            .timeout(Timeout::Answer)
            .output()
            .expect("it ran");
        assert_eq!(String::from_utf8_lossy(&said.stdout), "part LOUD\n");

        breakers(scratch.path(), (&root, &commit), owed, (&archive, &rustup));
    }

    /// The source `archive` of `owed`, of the commit `at`, broken in each
    /// way a release may not carry, each refused: not listed, a crate its
    /// build compiles missing, another profile in its recipe, other
    /// features, and a crate whose code is gone.
    fn breakers(
        directory: &Path,
        (root, commit): (&Path, &str),
        owed: &Owed,
        (archive, rustup): (&Path, &Path),
    ) {
        let file = archive
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a name");
        let members = members_of(archive);
        let top = "standin-0.1.0-source/";
        let broken = |name: &str, change: &dyn Fn(&mut Vec<Member>)| {
            let build = directory.join(name);
            fs::create_dir_all(&build).expect("made");
            let mut changed = members.clone();
            change(&mut changed);
            rewritten(&build.join(file), &changed);
            proved(owed, &build.join(file), file, rustup)
        };
        let said =
            |refused: Result<(), Unsourced>| atomos_error::said(&refused.expect_err("refused"));

        let other = directory.join("other");
        fs::create_dir_all(&other).expect("made");
        fs::write(other.join("atomos_0.1.0~1_amd64.deb"), "").expect("written");
        assert_eq!(
            said(listed(root, commit, "0.1.0", &listing(&other))),
            format!(
                "the release carries standin, conveyed under GPL-2.0-only, and its SHA256SUMS lists no {file}, its complete corresponding source, beside it (the GPL, version 2, section 3): build the release with the commit's own `cargo xtask release build`, which writes the source and builds the program from it"
            )
        );

        let lacking = broken("lacking", &|members| {
            members
                .retain(|(name, _, _)| !name.starts_with(&format!("{top}{VENDOR}/standin-dep-")));
        });
        assert_eq!(
            said(lacking),
            format!(
                "{file} holds no standin-dep 1.0.0, which standin's build compiles (vendor/standin-dep-1.0.0/Cargo.toml is not there): build the release anew"
            )
        );

        let replaced = |from: &'static str, to: &'static str, path: &'static str| {
            move |members: &mut Vec<Member>| {
                for (name, _, data) in members.iter_mut() {
                    if name == &format!("{top}{path}") {
                        let text = String::from_utf8(data.take().expect("a file")).expect("text");
                        *data = Some(text.replace(from, to).into_bytes());
                    }
                }
            }
        };
        let profile = broken(
            "profile",
            &replaced("--profile release", "--profile dev", RECIPE),
        );
        assert_eq!(
            said(profile),
            format!(
                "{file}'s recipe says `cargo build --locked --offline --profile dev -p atomos-standin -p release-features`, not `cargo build --locked --offline --profile release -p atomos-standin -p release-features`, the command with the profile and features the release set names: build the release anew"
            )
        );

        let features = broken(
            "features",
            &replaced("[\"loud\"]", "[]", "release-features/Cargo.toml"),
        );
        assert!(matches!(features, Err(Unsourced::Features { .. })));

        let codeless = broken("codeless", &|members| {
            members
                .retain(|(name, _, _)| name != &format!("{top}crates/atomos-standin/src/main.rs"));
        });
        assert!(
            matches!(&codeless, Err(Unsourced::Unbuilt { program, .. }) if program == "standin"),
            "{}",
            codeless
                .as_ref()
                .map_or_else(|error| atomos_error::said(error), |()| "built".to_owned())
        );
    }

    /// Verifies: the GPL, version 2, section 3, holds nothing of a release
    /// without a program under it. Technique: the stand-in's program under
    /// MIT, as no program of the release set is under GPL-2.0-only until the
    /// first release that carries the Shell. Oracle: specification -- no
    /// source owed, and a release of no source held by nothing.
    #[test]
    fn a_release_without_a_program_under_the_gpl_2_owes_no_source() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let (root, commit, cargo) = workspace(scratch.path(), "MIT");
        let owing = owing(&root, &commit).expect("told");
        assert_eq!(owing, Vec::new());
        assert_eq!(owed(&root, &cargo, &owing).expect("resolved"), Vec::new());
        listed(&root, &commit, "0.1.0", &[]).expect("nothing owed");
        // The release's build writes no source beside its package, and
        // states no revision for one.
        let (work, out) = (scratch.path().join("work"), scratch.path().join("out"));
        fs::create_dir_all(&out).expect("made");
        released(scratch.path(), (&root, &commit), (&work, &out), |_| {
            panic!("no revision stated where no source is owed")
        })
        .expect("built");
        assert_eq!(fs::read_dir(&out).expect("read").count(), 0);
    }

    /// The release's build of `commit` of the stand-in workspace at
    /// `root`, below `directory`: its sources written into `out`, laid out
    /// under `work`, cargo asked with the stand-in's registry and the
    /// revision `stating` says.
    fn released(
        directory: &Path,
        (root, commit): (&Path, &str),
        (work, out): (&Path, &Path),
        stating: impl FnOnce(&Path) -> Result<Vec<(String, String)>, crate::release::programs::Error>,
    ) -> Result<(), crate::release::build::Error> {
        let surroundings = crate::release::build::Surroundings {
            variables: vec![(
                "CARGO_HOME".to_owned(),
                directory.join("cargo-home").display().to_string(),
            )],
            mask: 0o022,
        };
        crate::release::build::sourced(
            root,
            (commit, "0.1.0", 1_766_397_600),
            (
                &surroundings,
                &crate::release::build::Homes::from_environment().rustup,
            ),
            (work, out),
            stating,
        )
    }

    /// Verifies: the release's build writes the source of a program under
    /// the GPL, version 2, beside its package and proves it before it is
    /// listed (brief item 1 and 2, as `release build` holds them).
    /// Technique: the build's step of the sources on the stand-in
    /// workspace, its revision stated by the test. Oracle: specification --
    /// the one file, of the name the release lists, stating the revision,
    /// and nothing of it left laid out.
    #[test]
    fn the_release_s_build_writes_and_proves_the_source_beside_its_package() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let (root, commit, _) = workspace(scratch.path(), "GPL-2.0-only");
        let (work, out) = (scratch.path().join("work"), scratch.path().join("out"));
        fs::create_dir_all(&out).expect("made");
        let stated = commit.clone();
        released(scratch.path(), (&root, &commit), (&work, &out), move |_| {
            Ok(vec![("ATOMOS_COMMIT".to_owned(), stated)])
        })
        .expect("built");
        let names: Vec<String> = fs::read_dir(&out)
            .expect("read")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, ["standin-0.1.0-source.tar"]);
        let config = members_of(&out.join(&names[0]))
            .into_iter()
            .find(|(name, _, _)| name == "standin-0.1.0-source/.cargo/config.toml")
            .and_then(|(_, _, data)| data)
            .expect("the configuration");
        assert!(
            String::from_utf8_lossy(&config).contains(&format!("ATOMOS_COMMIT = \"{commit}\"")),
            "{}",
            String::from_utf8_lossy(&config)
        );
        assert_eq!(
            fs::read_dir(work.join("source")).expect("read").count(),
            0,
            "laid out and taken away"
        );
    }

    /// Verifies: the proof refuses a rustup home it cannot build with,
    /// saying so, rather than blaming the source. Technique: a relative
    /// home, as a build with neither `RUSTUP_HOME` nor `HOME` names one.
    /// Oracle: specification -- the refusal's words.
    #[test]
    fn a_source_is_proved_with_rustup_s_home_named_by_an_absolute_path() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let refused = built_from(
            &owed_of("release", &[]),
            "aosh-0.1.0-source.tar",
            scratch.path(),
            Path::new(".rustup"),
        )
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            "rustup's home, .rustup, is no absolute path, and aosh's source is built in a directory of its own with the toolchain rustup keeps there: set RUSTUP_HOME, or HOME, to an absolute path"
        );
    }

    #[test]
    fn a_release_that_cannot_tell_its_sources_says_why_alone() {
        // Specification: an error of the sources is the build's as it
        // says itself, whether of telling or of writing.
        let untreed = super::Error::Untreed {
            program: "aosh".to_owned(),
            package: "atomos-aosh".to_owned(),
        };
        let said = atomos_error::said(&untreed);
        assert_eq!(
            atomos_error::said(&crate::release::build::Error::from(untreed)),
            said
        );
    }

    #[test]
    fn a_program_s_licence_is_the_one_it_declares_or_its_crate_s_own() {
        // Partition: a licence of its own, inherited from the workspace, a
        // declared one beside either, none, and a manifest of no package.
        let read = |text: &str| toml::from_str::<toml::Table>(text).expect("TOML");
        let licensed = |text: &str| super::licensed(&read(text), Some("GPL-2.0-only"));
        let pair = |name: &str, licence: &str| Some((name.to_owned(), licence.to_owned()));
        assert_eq!(
            licensed("[package]\nname = \"a\"\nlicense = \"MIT\"\n"),
            pair("a", "MIT")
        );
        assert_eq!(
            licensed("[package]\nname = \"a\"\nlicense.workspace = true\n"),
            pair("a", "GPL-2.0-only")
        );
        assert_eq!(
            licensed(
                "[package]\nname = \"a\"\nlicense = \"Apache-2.0\"\n\n[package.metadata.atomos]\nlicence = \"GPL-3.0-or-later\"\n"
            ),
            pair("a", "GPL-3.0-or-later")
        );
        assert_eq!(licensed("[package]\nname = \"a\"\n"), None);
        assert_eq!(
            licensed("[package]\nname = \"a\"\nlicense.workspace = false\n"),
            None
        );
        assert_eq!(licensed("[workspace]\nmembers = []\n"), None);
    }
}
