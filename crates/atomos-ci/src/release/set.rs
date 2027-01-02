// SPDX-License-Identifier: Apache-2.0

//! The release set: every program the release builds in its one cargo
//! invocation of the `release` profile, read from where each is declared,
//! each with the package of the workspace that builds it -- a `[[bin]]` of
//! its manifest, or its `src/main.rs` where it names none -- and why it is
//! built:
//!
//! - **the command line**, the program of the package the Debian package
//!   is ([decision 0069](../../../../docs/decisions/0069-a-debian-package-for-debian-13.md),
//!   `crates/atomos-cli`): `atomos`;
//! - **beside it**, every program the one table of atomos's programs
//!   derives for the package to ship in `/usr/lib/atomos` -- its rows of
//!   the set `beside` (`crates/atomos-programs/programs.tsv`, derived from
//!   every crate's `[package.metadata.atomos]` by roots and need edges);
//! - **a tool** the release is made with and never ships: each package
//!   whose `[package.metadata.atomos]` declares `host = "release-tool"` --
//!   `atomos-manual-build`, which the release step runs to build the manual
//!   and gather the desktop;
//! - **the atomos Desktop's** programs: the table's rows of the set
//!   `desktop`.
//!
//! Each program with the profile it is built with: [`PROFILE`], or the one
//! the table names for it where its panic strategy needs another -- the
//! compositor's `release-compositor` -- and the directory a system holds it
//! in, and whether it carries a settings schema the Desktop's tree holds.
//!
//! Cargo unifies features across what one invocation builds, so the
//! programs of the release profile are a build root of their own (decision
//! 0159, its record's "Left": "the release set becomes a root of the
//! generator, read from the one table"; archreview-r9 R9-3): `cargo xtask
//! build features` records what cargo resolves for them as the root
//! `release` of the epoch generator's file ([`together`]), and writes the
//! set itself beside that file ([`PATH`], [`written`]). The set is what the
//! one entry point builds, a cargo invocation a profile (`cargo xtask
//! build programs`, [`crate::release::programs`], decision 0318), and
//! what `ci/release-flags.sh`'s `release_set` reads: the effect stage, the
//! release step and the reproducibility check build exactly its packages.
//! Nothing here is a list kept by hand.
//!
//! The Debian package's assets are a list cargo-deb reads as written, so
//! they stay one in `crates/atomos-cli`'s manifest ([`assets`]), held equal
//! to the set's command line and the programs beside it by a test; the
//! `deps` stage holds each asset's graph, as a release builds it -- no
//! development dependency, the default features, the target the release is
//! built for -- to the features no shipped program may turn on and the
//! crates none may link (`ci/deny-shipped.toml`): clap's `color`, so that
//! `atomos-output`'s `NO_COLOR` and `TERM=dumb` are the one colour policy
//! and `--help` is plain text (decision 0156), and `regex` (decision
//! 0437).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use atomos_cargo_workspace::manifest::{self, Fact};
use atomos_conformance::Tree;

/// The manifest of the package the Debian package is: the command line's.
pub const CLI: &str = "crates/atomos-cli/Cargo.toml";

/// The one table of atomos's programs, as the release's shell steps read
/// it: whose rows of the sets `beside` and `desktop` the set takes.
pub const TABLE: &str = "crates/atomos-programs/programs.tsv";

/// Where the set is written down, from the workspace's directory: beside
/// the resolved features, whose root `release` it is.
pub const PATH: &str = "crates/atomos-epoch/data/release-set.tsv";

/// What a package that builds a tool the release is made with declares as
/// its `host` in `[package.metadata.atomos]`.
pub const RELEASE_TOOL: &str = "release-tool";

/// The profile the set is built with but for a program whose panic
/// strategy needs another, which the table names.
pub const PROFILE: &str = "release";

/// The directory below `/` the Debian package installs the command line in:
/// beside the programs it ships (`crates/atomos-cli`'s
/// `[package.metadata.deb]`).
pub const CLI_DIRECTORY: &str = "usr/lib/atomos";

/// What a package declares among the `data` of its
/// `[package.metadata.atomos]` whose program carries a settings schema,
/// which the Desktop's tree then holds.
const SCHEMA: &str = "schema";

/// Where a release's programs are built.
const RELEASE: &str = "target/release/";

/// The table's sets of programs, as its derivation writes them: a
/// program of `preview` is one a test image's preview carries until a
/// roadmap row ends it (decision 0338), and the release ships it beside
/// the command line as one of `beside`.
const SETS: [&str; 5] = ["desktop", "preview", "beside", "tested", "none"];

/// Why the release builds a program: each kind the word of the
/// declaration it is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The program of the package the Debian package is.
    CommandLine,
    /// A program the Debian package ships beside the command line.
    Beside,
    /// A tool the release is made with, never shipped: `release-tool`.
    ReleaseTool,
    /// A program of the atomos Desktop.
    Desktop,
}

impl Kind {
    /// The kind as the written set names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::CommandLine => "command-line",
            Self::Beside => "beside",
            Self::ReleaseTool => RELEASE_TOOL,
            Self::Desktop => "desktop",
        }
    }

    /// Whether the Debian package ships a program of this kind among its
    /// assets, beside or as the command line.
    #[must_use]
    pub const fn packaged(self) -> bool {
        matches!(self, Self::CommandLine | Self::Beside)
    }
}

/// A program the release builds.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Program {
    /// The package that builds it.
    pub package: String,
    /// The package's manifest, from the root.
    pub manifest: String,
    /// The program's name.
    pub program: String,
    /// Why the release builds it.
    pub kind: Kind,
    /// The cargo profile it is built with: [`PROFILE`], or the one the table
    /// names for it.
    pub profile: String,
    /// Whether it carries a settings schema, which the Desktop's tree then
    /// holds.
    pub schema: bool,
    /// The directory a system holds it in, below `/`: none for a tool, which
    /// no system holds.
    pub directory: Option<String>,
}

/// A row of the table the release builds a program of: the program, its
/// package, the directory a system holds it in, its profile and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The program.
    pub program: String,
    /// Its package.
    pub package: String,
    /// The directory below `/` a system holds it in.
    pub directory: String,
    /// The cargo profile it is built with.
    pub profile: String,
    /// Why the release builds it: [`Kind::Beside`] or [`Kind::Desktop`].
    pub kind: Kind,
}

atomos_error::error! {
    /// Why the release set, or the Debian package's assets, could not be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// A file could not be read.
        #[error("{0}")]
        File(String),
        /// A member's manifest the workspace's one reader of Cargo's files
        /// refuses.
        #[error("{path} cannot be read as the workspace reads a manifest: {why}")]
        Manifest {
            /// The manifest, from the workspace's directory.
            path: String,
            /// Why not.
            why: String,
        },
        /// An asset names a program no package builds.
        #[error("the Debian package ships {0}, which no package of the workspace builds")]
        Unbuilt(String),
        /// The assets name no program.
        #[error("the Debian package's assets name no program the workspace builds")]
        Nothing,
        /// The package the Debian package is builds no program.
        #[error("{CLI}, the package the Debian package is, builds no program")]
        NoCommandLine,
        /// A package declares a tool the release is made with and builds no
        /// program.
        #[error("{0} declares host = \"{RELEASE_TOOL}\" and builds no program")]
        NoTool(String),
        /// A line of the table that is no program's row.
        #[error(
            "line {line} of {TABLE}, {text:?}, is no program, package, directory, profile and set \
             (desktop, preview, beside, tested or none), each a word"
        )]
        Row {
            /// Which, counting from one.
            line: usize,
            /// What it says.
            text: String,
        },
        /// A program of the table that its package does not build.
        #[error("{TABLE} names {program} of {package}, which no package of the workspace builds so")]
        Unlisted {
            /// The program.
            program: String,
            /// The package the table names.
            package: String,
        },
        /// A program the set would build for two reasons.
        #[error("{program} is in the release set as {first} and as {second}")]
        Twice {
            /// The program.
            program: String,
            /// The first reason.
            first: &'static str,
            /// The second.
            second: &'static str,
        },
    }
}

/// What the manifests say of the programs the workspace builds.
struct Built {
    /// Each program, with its package and manifest.
    programs: BTreeMap<String, (String, String)>,
    /// Each package that declares a tool the release is made with, with
    /// its manifest.
    tools: BTreeMap<String, String>,
    /// Each package whose program carries a settings schema.
    schemas: BTreeSet<String>,
    /// The Debian package's assets, as [`CLI`] declares them: none where
    /// the tree holds no such manifest.
    assets: Option<Vec<manifest::Asset>>,
}

impl Built {
    /// The programs `package` builds, in their names' order, each with its
    /// manifest.
    fn of(&self, package: &str) -> Vec<(&str, &str)> {
        self.programs
            .iter()
            .filter(|(_, (of, _))| of == package)
            .map(|(program, (_, manifest))| (program.as_str(), manifest.as_str()))
            .collect()
    }
}

/// Every program the manifests of `tree` build, and the tools the release
/// is made with: each manifest read by the workspace's one reader of
/// Cargo's files (`atomos_cargo_workspace::manifest`), the one the table of programs
/// is derived with, so that the two cannot read a package's name, its
/// programs or its `host` apart.
fn built(tree: &Tree) -> Result<Built, Unread> {
    let mut built = Built {
        programs: BTreeMap::new(),
        tools: BTreeMap::new(),
        schemas: BTreeSet::new(),
        assets: None,
    };
    for (path, bytes) in tree.under(&["crates/"]) {
        // A crate's own manifest, flat or under its place; never one of a
        // fixture beneath it.
        let Some(directory) = atomos_conformance::domains::in_crate(path)
            .filter(|krate| krate.within == "Cargo.toml")
            .map(|krate| krate.directory)
        else {
            continue;
        };
        let refused = |why: String| Unread::Manifest {
            path: path.to_owned(),
            why,
        };
        let text =
            std::str::from_utf8(bytes).map_err(|error| refused(atomos_error::said(&error)))?;
        let manifest = manifest::read(text).map_err(|error| refused(atomos_error::said(&error)))?;
        if path == CLI {
            built.assets = Some(manifest.assets.clone());
        }
        let Some(package) = manifest.name.as_deref() else {
            continue;
        };
        if manifest.program.get("host") == Some(&Fact::Text(RELEASE_TOOL.to_owned())) {
            built.tools.insert(package.to_owned(), path.to_owned());
        }
        if let Some(Fact::Texts(data)) = manifest.program.get("data")
            && data.iter().any(|datum| datum == SCHEMA)
        {
            built.schemas.insert(package.to_owned());
        }
        let mut names: Vec<&str> = manifest.binaries.iter().map(String::as_str).collect();
        if names.is_empty() && tree.file(&format!("{directory}/src/main.rs")).is_some() {
            names.push(package);
        }
        for name in names {
            built
                .programs
                .insert(name.to_owned(), (package.to_owned(), path.to_owned()));
        }
    }
    Ok(built)
}

/// Every program the Debian package of `tree` ships, in its assets' order:
/// each asset under `target/release/` that is a program of the workspace's.
///
/// The assets are `crates/atomos-cli`'s, as the workspace's one reader of
/// a manifest reads them, the one that reads every manifest here.
///
/// # Errors
///
/// That manifest is not there, a manifest cannot be read, an asset names a
/// program no package builds, or the assets name none.
pub fn assets(tree: &Tree) -> Result<Vec<Program>, Unread> {
    let built = built(tree)?;
    let assets = built
        .assets
        .as_deref()
        .ok_or_else(|| Unread::File(format!("{CLI} is not there")))?;
    let mut shipped = Vec::new();
    for asset in assets {
        let source = asset.source.as_deref().unwrap_or_default();
        let Some(name) = source
            .strip_prefix(RELEASE)
            .filter(|name| !name.contains('/'))
        else {
            continue;
        };
        let (package, manifest) = built
            .programs
            .get(name)
            .ok_or_else(|| Unread::Unbuilt(source.to_owned()))?;
        let kind = if manifest == CLI {
            Kind::CommandLine
        } else {
            Kind::Beside
        };
        shipped.push(Program {
            package: package.clone(),
            manifest: manifest.clone(),
            program: name.to_owned(),
            kind,
            profile: PROFILE.to_owned(),
            schema: built.schemas.contains(package),
            directory: asset.destination.as_deref().map(installed_in),
        });
    }
    if shipped.is_empty() {
        return Err(Unread::Nothing);
    }
    Ok(shipped)
}

/// The directory below `/` an asset's destination puts its file in: the
/// destination where it ends in `/`, a directory, else the one it names the
/// file in.
fn installed_in(destination: &str) -> String {
    let directory = if destination.ends_with('/') {
        destination
    } else {
        destination
            .rsplit_once('/')
            .map_or("", |(directory, _)| directory)
    };
    directory.trim_matches('/').to_owned()
}

/// The release set of `tree`: the command line, the programs beside it in
/// the table's order, the tools the release is made with in their names'
/// order, and the atomos Desktop's programs in the table's order -- each
/// with its profile, the compositor's its own.
///
/// # Errors
///
/// A manifest that is no TOML; a command line that builds no program; the
/// table that cannot be read or holds a line that is no program's row
/// ([`released`]); a program of the table its package does not build; a
/// tool's package that builds no program; and a program the set would build
/// for two reasons.
pub fn of(tree: &Tree) -> Result<Vec<Program>, Unread> {
    let built = built(tree)?;
    let program = |program: &str,
                   (manifest, package): (&str, &str),
                   kind,
                   profile: &str,
                   directory: Option<&str>| Program {
        package: package.to_owned(),
        manifest: manifest.to_owned(),
        program: program.to_owned(),
        kind,
        profile: profile.to_owned(),
        schema: built.schemas.contains(package),
        directory: directory.map(str::to_owned),
    };
    let cli = built
        .programs
        .iter()
        .filter(|(_, (_, manifest))| manifest == CLI)
        .map(|(name, (package, manifest))| {
            program(
                name,
                (manifest, package),
                Kind::CommandLine,
                PROFILE,
                Some(CLI_DIRECTORY),
            )
        })
        .collect::<Vec<_>>();
    if cli.is_empty() {
        return Err(Unread::NoCommandLine);
    }
    let table = tree
        .file(TABLE)
        .ok_or_else(|| Unread::File(format!("{TABLE} is not there")))?;
    let mut rows = Vec::new();
    for listed in released(&String::from_utf8_lossy(table))? {
        let Some((_, manifest)) = built
            .programs
            .get(&listed.program)
            .filter(|(of, _)| *of == listed.package)
        else {
            return Err(Unread::Unlisted {
                program: listed.program,
                package: listed.package,
            });
        };
        rows.push(program(
            &listed.program,
            (manifest, &listed.package),
            listed.kind,
            &listed.profile,
            Some(&listed.directory),
        ));
    }
    let mut tools = Vec::new();
    for (package, manifest) in &built.tools {
        let programs = built.of(package);
        if programs.is_empty() {
            return Err(Unread::NoTool(package.clone()));
        }
        tools.extend(
            programs.into_iter().map(|(name, _)| {
                program(name, (manifest, package), Kind::ReleaseTool, PROFILE, None)
            }),
        );
    }
    let (beside, desktop): (Vec<_>, Vec<_>) =
        rows.into_iter().partition(|row| row.kind == Kind::Beside);
    let set: Vec<Program> = [cli, beside, tools, desktop].concat();
    let mut seen: BTreeMap<&str, Kind> = BTreeMap::new();
    for program in &set {
        if let Some(first) = seen.insert(&program.program, program.kind) {
            return Err(Unread::Twice {
                program: program.program.clone(),
                first: first.word(),
                second: program.kind.word(),
            });
        }
    }
    Ok(set)
}

/// The programs of the table `text` the release builds, each with its
/// package, directory, profile and kind: the rows whose set is `beside`,
/// `preview` -- shipped as one of `beside` -- or `desktop`, in the table's
/// order. A line is a comment (`#`) or a row of five words, tab-separated
/// -- the program, its package, its directory, its profile and its set,
/// one of `desktop`, `preview`, `beside`, `tested` and `none`: a program
/// of `tested` is built in a cargo run of its own, after the release's
/// ([`tested`]), never in the release's.
///
/// # Errors
///
/// [`Unread::Row`] for a line of another form.
pub fn released(text: &str) -> Result<Vec<Listed>, Unread> {
    Ok(rows(text)?
        .into_iter()
        .filter_map(|[program, package, directory, profile, set]| {
            let kind = match set {
                "beside" | "preview" => Kind::Beside,
                "desktop" => Kind::Desktop,
                _ => return None,
            };
            Some(Listed {
                program: program.to_owned(),
                package: package.to_owned(),
                directory: directory.to_owned(),
                profile: profile.to_owned(),
                kind,
            })
        })
        .collect())
}

/// The packages of the programs no image carries yet and of the tools of
/// the build host's that a machine's test runs -- the table `text`'s rows
/// of the set `tested`, a tool's with no directory (`-`) -- each once with
/// its profile, in the table's order: built as they would ship, with the
/// release's flags, in cargo runs of their own after the release's, so that
/// the programs a release ships keep the features cargo unified for them.
///
/// # Errors
///
/// [`Unread::Row`] for a line that is no program's row.
pub fn tested(text: &str) -> Result<Vec<(String, String)>, Unread> {
    let mut tested: Vec<(String, String)> = Vec::new();
    for [_, package, _, profile, set] in rows(text)? {
        let row = (package.to_owned(), profile.to_owned());
        if set == "tested" && !tested.contains(&row) {
            tested.push(row);
        }
    }
    Ok(tested)
}

/// The rows of the table `text`, each its five words: a line is a comment
/// (`#`) or a row of five words, tab-separated, the last one of [`SETS`].
///
/// # Errors
///
/// [`Unread::Row`] for a line of another form.
fn rows(text: &str) -> Result<Vec<[&str; 5]>, Unread> {
    let mut rows = Vec::new();
    for (at, line) in text.lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [program, package, directory, profile, set] = fields[..] else {
            return Err(row(at, line));
        };
        if fields.iter().any(|field| !word(field)) || !SETS.contains(&set) {
            return Err(row(at, line));
        }
        rows.push([program, package, directory, profile, set]);
    }
    Ok(rows)
}

/// Whether `field` is a word of the table: not empty, and no space or
/// control character in it.
fn word(field: &str) -> bool {
    !field.is_empty() && !field.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The refusal of the line `line`, counting from nought.
fn row(at: usize, line: &str) -> Unread {
    Unread::Row {
        line: at + 1,
        text: line.to_owned(),
    }
}

/// The packages of `set`, each once, with its manifest, in order.
#[must_use]
pub fn packages(set: &[Program]) -> Vec<(&str, &str)> {
    let mut packages: Vec<(&str, &str)> = set
        .iter()
        .map(|program| (program.package.as_str(), program.manifest.as_str()))
        .collect();
    packages.sort_unstable();
    packages.dedup();
    packages
}

/// The programs of `set` the release builds in its one cargo invocation of
/// [`PROFILE`], whose features cargo unifies: the root `release` of the epoch
/// generator. A program of another profile -- the compositor's -- is built
/// in an invocation of its own, and is no part of the root.
#[must_use]
pub fn together(set: &[Program]) -> Vec<Program> {
    set.iter()
        .filter(|program| program.profile == PROFILE)
        .cloned()
        .collect()
}

/// The file's head: what it is and who writes it.
pub const HEAD: &str = "\
# @generated by `cargo xtask build features`: the release set, every
# program the release builds -- the command line, the programs the table of
# programs (crates/atomos-programs/programs.tsv) puts beside it and the
# Desktop's, and the tools it is made with (host = \"release-tool\") -- each
# with the profile it is built with, a cargo invocation a profile, whose
# features cargo unifies; those of the release profile recorded as the root
# `release` of resolved-features.tsv beside it (decision 0159). `cargo xtask
# build programs` builds exactly these (decision 0318) and
# ci/release-flags.sh's release_set reads them; the deps stage fails a
# commit where this file differs from what the driver reads from the tree.
# Never by hand.
# <program>\t<package>\t<kind: command-line, beside, release-tool, desktop>\t<profile>\t<schema or ->\t<directory below /, - for none>
";

/// The set's text: its [`HEAD`], then each program a line, in the set's
/// order: its name, its package, its kind, its profile, `schema` where it
/// carries one and the directory a system holds it in, tab-separated, `-`
/// for no schema and no directory.
#[must_use]
pub fn written(set: &[Program]) -> String {
    let mut text = HEAD.to_owned();
    for program in set {
        let _ = writeln!(
            text,
            "{}\t{}\t{}\t{}\t{}\t{}",
            program.program,
            program.package,
            program.kind.word(),
            program.profile,
            if program.schema { SCHEMA } else { "-" },
            program.directory.as_deref().unwrap_or("-")
        );
    }
    text
}

/// The files of the workspace at `root` the set is read from, as a tree:
/// each crate's manifest below `crates/` -- flat, `crates/<folder>`, as
/// every crate is until the move, or under its place, a domain's, a
/// group's or a component's folder (roadmap M3.82) -- each such crate's
/// `src/main.rs`, and the table. Nothing below a crate's folder is read:
/// a manifest there is a fixture's.
///
/// # Errors
///
/// [`Unread::File`] for a directory or a file that cannot be read.
pub fn files(root: &Path) -> Result<Tree, Unread> {
    let unread = |path: &Path, error: &std::io::Error| {
        Unread::File(format!(
            "{} cannot be read: {}",
            path.display(),
            atomos_error::said(error)
        ))
    };
    let mut tree = Tree::new();
    let mut take = |relative: String| -> Result<(), Unread> {
        let path = root.join(&relative);
        match std::fs::read(&path) {
            Ok(bytes) => {
                tree.insert(relative, bytes);
                Ok(())
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(unread(&path, &error)),
        }
    };
    let mut left = vec![("crates".to_owned(), 0)];
    while let Some((directory, depth)) = left.pop() {
        let manifest = format!("{directory}/Cargo.toml");
        if depth > 0 && root.join(&manifest).exists() {
            take(manifest)?;
            take(format!("{directory}/src/main.rs"))?;
            continue;
        }
        let folder = root.join(&directory);
        for entry in std::fs::read_dir(&folder).map_err(|error| unread(&folder, &error))? {
            let entry = entry.map_err(|error| unread(&folder, &error))?;
            let below = format!("{directory}/{}", entry.file_name().to_string_lossy());
            // A place's folder, or a crate's own: never one within a crate,
            // as the domain table reads a path
            // (`atomos_conformance::domains::in_crate`).
            let within_a_crate =
                atomos_conformance::domains::in_crate(&format!("{below}/Cargo.toml"))
                    .is_some_and(|krate| krate.directory != below);
            if entry.path().is_dir() && !within_a_crate {
                left.push((below, depth + 1));
            }
        }
    }
    take(TABLE.to_owned())?;
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_conformance::Tree;
    use proptest::prelude::{prop, prop_assert_eq, proptest};

    use super::{
        CLI, HEAD, Kind, Listed, Program, TABLE, Unread, assets, files, installed_in, of, packages,
        released, tested, together, written,
    };

    /// A tree of the CLI's manifest, whose Debian package's assets are
    /// `assets`, and `others`.
    fn tree(assets: &str, others: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        tree.insert(
            CLI,
            format!("[package]\nname = \"atomos-cli\"\n\n[[bin]]\nname = \"atomos\"\n\n[package.metadata.deb]\nassets = {assets}\n"),
        );
        for (path, text) in others {
            tree.insert(*path, *text);
        }
        tree
    }

    /// The set as its quadruples: package, manifest, program, kind.
    fn said(set: &[Program]) -> Vec<(&str, &str, &str, Kind)> {
        set.iter()
            .map(|program| {
                (
                    program.package.as_str(),
                    program.manifest.as_str(),
                    program.program.as_str(),
                    program.kind,
                )
            })
            .collect()
    }

    /// A tree of a release of every kind: `atomos` the command line,
    /// `atomos-init` beside it, `atomos-manual-build` a tool and
    /// `atomos-xtask` none, `atomos-clocks` the Desktop's of the release
    /// profile, with a settings schema, and `atomos-compositor` of its own,
    /// `atomos-shell` carried by none; the table `table` in it.
    fn release(table: &str) -> Tree {
        let mut tree = tree(
            "[[\"target/release/atomos\", \"usr/lib/atomos/\", \"755\"], [\"target/release/atomos-init\", \"usr/lib/atomos/\", \"644\"]]",
            &[
                (
                    "crates/atomos-init/Cargo.toml",
                    "[package]\nname = \"atomos-init\"\n",
                ),
                ("crates/atomos-init/src/main.rs", "fn main() {}\n"),
                (
                    "crates/atomos-manual-build/Cargo.toml",
                    "[package]\nname = \"atomos-manual-build\"\n\n[package.metadata.atomos]\nhost = \"release-tool\"\n\n[[bin]]\nname = \"atomos-manual-build\"\n",
                ),
                (
                    "crates/atomos-xtask/Cargo.toml",
                    "[package]\nname = \"atomos-xtask\"\n\n[package.metadata.atomos]\nhost = \"tool\"\n",
                ),
                ("crates/atomos-xtask/src/main.rs", "fn main() {}\n"),
                (
                    "crates/atomos-clocks/Cargo.toml",
                    "[package]\nname = \"atomos-clocks\"\n\n[package.metadata.atomos]\ndata = [\"entry\", \"schema\"]\n",
                ),
                ("crates/atomos-clocks/src/main.rs", "fn main() {}\n"),
                (
                    "crates/atomos-compositor/Cargo.toml",
                    "[package]\nname = \"atomos-compositor\"\n",
                ),
                ("crates/atomos-compositor/src/main.rs", "fn main() {}\n"),
                (
                    "crates/atomos-shell/Cargo.toml",
                    "[package]\nname = \"atomos-shell\"\n",
                ),
                ("crates/atomos-shell/src/main.rs", "fn main() {}\n"),
            ],
        );
        tree.insert(TABLE, table);
        tree
    }

    /// The table of [`release`]'s programs.
    const TABLE_TEXT: &str = "# <program>\t<package>\t<directory>\t<profile>\t<set>\n\
                              atomos-clocks\tatomos-clocks\tusr/bin\trelease\tdesktop\n\
                              atomos-compositor\tatomos-compositor\tusr/lib/atomos\trelease-compositor\tdesktop\n\
                              atomos-init\tatomos-init\tusr/lib/atomos\trelease\tbeside\n\
                              atomos-shell\tatomos-shell\tusr/lib/atomos\trelease\tnone\n";

    /// The tree [`release`] lays without the file at `path`.
    fn without(path: &str) -> Tree {
        let complete = release(TABLE_TEXT);
        let mut tree = Tree::new();
        for (at, bytes) in complete.under(&[""]) {
            if at != path {
                tree.insert(at, bytes);
            }
        }
        tree
    }

    #[test]
    fn a_release_ships_the_programs_its_package_names() {
        // Technique: partition -- a [[bin]], a program of its src/main.rs,
        // an asset as a table, an asset that is no program, an asset of
        // neither form, a link; the order is the assets'. Oracle:
        // cargo-deb's two forms of an asset (a list of three, a table with
        // its source).
        let tree = tree(
            "[[\"target/release/atomos\", \"usr/bin/\", \"755\"], { source = \"target/release/atomos-init\" }, [\"README.md\", \"usr/share/doc/\"], [\"target/release/x/y\", \"usr/lib/\"], \"target/release/atomos\", { dest = \"usr/bin/atomos\", link_name = \"../lib/atomos/atomos\" }]",
            &[
                (
                    "crates/atomos-init/Cargo.toml",
                    "[package]\nname = \"atomos-init\"\n",
                ),
                ("crates/atomos-init/src/main.rs", "fn main() {}\n"),
                (
                    "crates/atomos-lib/Cargo.toml",
                    "[package]\nname = \"atomos-lib\"\n",
                ),
                ("crates/atomos-lib/tests/fixture/Cargo.toml", "not read"),
                ("crates/atomos-anonymous/Cargo.toml", "[lib]\n"),
            ],
        );
        let shipped = assets(&tree).expect("read");
        assert_eq!(
            said(&shipped),
            [
                ("atomos-cli", CLI, "atomos", Kind::CommandLine),
                (
                    "atomos-init",
                    "crates/atomos-init/Cargo.toml",
                    "atomos-init",
                    Kind::Beside
                )
            ]
        );
        assert_eq!(packages(&shipped).len(), 2);
    }

    /// Verifies: decision 0156, roadmap M3.82. Technique: partition (a
    /// program under a flat domain, one under a component, a fixture's
    /// manifest beneath a crate). Oracle: specification (the package that
    /// builds a program is a crate's, wherever the crate lies).
    /// After the move, a program's package is found under its place, with
    /// its manifest's path there, as it is found flat.
    #[test]
    fn a_program_s_package_is_found_under_its_place() {
        let tree = tree(
            "[[\"target/release/atomos-init\", \"usr/bin/\"], [\"target/release/atomos-clocks\", \"usr/bin/\"]]",
            &[
                (
                    "crates/machine/atomos-init/Cargo.toml",
                    "[package]\nname = \"atomos-init\"\n",
                ),
                ("crates/machine/atomos-init/src/main.rs", "fn main() {}\n"),
                (
                    "crates/desktop/apps/clocks/atomos-clocks/Cargo.toml",
                    "[package]\nname = \"atomos-clocks\"\n\n[[bin]]\nname = \"atomos-clocks\"\n",
                ),
                (
                    "crates/desktop/apps/clocks/atomos-clocks/tests/fixture/Cargo.toml",
                    "not read",
                ),
            ],
        );
        assert_eq!(
            said(&assets(&tree).expect("read")),
            [
                (
                    "atomos-init",
                    "crates/machine/atomos-init/Cargo.toml",
                    "atomos-init",
                    Kind::Beside
                ),
                (
                    "atomos-clocks",
                    "crates/desktop/apps/clocks/atomos-clocks/Cargo.toml",
                    "atomos-clocks",
                    Kind::Beside
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-784. Technique: partition of an asset's
    /// destination -- a directory (ending in `/`), a file's path absolute
    /// and relative, a name in no directory, none. Oracle: cargo-deb's
    /// destinations: one ending in `/` is the directory the file goes in,
    /// else the file's own path.
    #[test]
    fn a_program_is_installed_in_its_destination_s_directory() {
        for (destination, directory) in [
            ("usr/lib/atomos/", "usr/lib/atomos"),
            ("/usr/lib/atomos/", "usr/lib/atomos"),
            ("usr/lib/atomos/atomos-init", "usr/lib/atomos"),
            ("/usr/bin/atomos", "usr/bin"),
            ("atomos", ""),
            ("/", ""),
        ] {
            assert_eq!(installed_in(destination), directory, "{destination:?}");
        }
        let tree = tree(
            "[[\"target/release/atomos\", \"usr/lib/atomos/atomos\", \"755\"], { source = \"target/release/atomos-init\", dest = \"atomos-init\" }, { source = \"target/release/atomos-init\" }]",
            &[
                (
                    "crates/atomos-init/Cargo.toml",
                    "[package]\nname = \"atomos-init\"\n",
                ),
                ("crates/atomos-init/src/main.rs", "fn main() {}\n"),
            ],
        );
        let directories: Vec<Option<String>> = assets(&tree)
            .expect("read")
            .into_iter()
            .map(|program| program.directory)
            .collect();
        assert_eq!(
            directories,
            [Some("usr/lib/atomos".to_owned()), Some(String::new()), None]
        );
    }

    #[test]
    fn what_cannot_be_shipped_is_said() {
        // Technique: error guessing, one cause a case; oracle: the cause
        // named.
        assert_eq!(
            assets(&tree(
                "[[\"target/release/atomos-gone\", \"usr/bin/\"]]",
                &[]
            )),
            Err(Unread::Unbuilt("target/release/atomos-gone".to_owned()))
        );
        assert_eq!(assets(&tree("[]", &[])), Err(Unread::Nothing));
        assert_eq!(
            assets(&Tree::new()),
            Err(Unread::File(format!("{CLI} is not there")))
        );
        assert!(assets(&tree("[]", &[("crates/atomos-a/Cargo.toml", "[package\n")])).is_err());
    }

    /// Verifies: REQ-CI-784. Technique: partition. Oracle: the sources'
    /// declarations.
    #[test]
    fn the_set_is_the_command_line_beside_it_the_tools_and_the_desktop_each_with_its_profile() {
        // Requirement: the release set is what the release's one entry point
        // builds, a cargo invocation a profile (decisions 0159 and 0318,
        // archreview-r9 R9-3), read from the one table and the facts it is
        // derived from -- not a tool of the workspace's own, not one no root
        // carries; the compositor among the Desktop's with its own profile,
        // and the root `release` of the epoch generator the programs of the
        // release profile alone. Technique: partition over every kind of
        // program and every reason one is not built. Oracle: decision
        // 0159's record and the entry point's builds.
        let set = of(&release(TABLE_TEXT)).expect("read");
        assert_eq!(
            said(&set),
            [
                ("atomos-cli", CLI, "atomos", Kind::CommandLine),
                (
                    "atomos-init",
                    "crates/atomos-init/Cargo.toml",
                    "atomos-init",
                    Kind::Beside
                ),
                (
                    "atomos-manual-build",
                    "crates/atomos-manual-build/Cargo.toml",
                    "atomos-manual-build",
                    Kind::ReleaseTool
                ),
                (
                    "atomos-clocks",
                    "crates/atomos-clocks/Cargo.toml",
                    "atomos-clocks",
                    Kind::Desktop
                ),
                (
                    "atomos-compositor",
                    "crates/atomos-compositor/Cargo.toml",
                    "atomos-compositor",
                    Kind::Desktop
                ),
            ]
        );
        assert_eq!(
            written(&set),
            format!(
                "{HEAD}atomos\tatomos-cli\tcommand-line\trelease\t-\tusr/lib/atomos\n\
                 atomos-init\tatomos-init\tbeside\trelease\t-\tusr/lib/atomos\n\
                 atomos-manual-build\tatomos-manual-build\trelease-tool\trelease\t-\t-\n\
                 atomos-clocks\tatomos-clocks\tdesktop\trelease\tschema\tusr/bin\n\
                 atomos-compositor\tatomos-compositor\tdesktop\trelease-compositor\t-\tusr/lib/atomos\n"
            )
        );
        assert!(
            HEAD.lines().take(5).any(|line| line.contains("@generated")),
            "{HEAD}"
        );
        assert_eq!(packages(&set).len(), 5);
        let packaged: Vec<bool> = set.iter().map(|program| program.kind.packaged()).collect();
        assert_eq!(packaged, [true, true, false, false, false]);
        // The root `release`: the compositor, built in an invocation of its
        // own, is no part of it.
        let root: Vec<String> = together(&set)
            .into_iter()
            .map(|program| program.program)
            .collect();
        assert_eq!(
            root,
            [
                "atomos",
                "atomos-init",
                "atomos-manual-build",
                "atomos-clocks"
            ]
        );
    }

    /// Verifies: REQ-CI-784. Technique: example. Oracle: the table's rows of
    /// the set `tested`.
    #[test]
    fn the_programs_a_machine_s_test_alone_runs_are_each_package_once_with_its_profile() {
        let table = "# a comment\n\
                     atomos-signer\tatomos-signer\tusr/lib/atomos\trelease\ttested\n\
                     atomos-signer-b\tatomos-signer\tusr/lib/atomos\trelease\ttested\n\
                     atomos-init\tatomos-init\tusr/lib/atomos\trelease\tbeside\n\
                     atomos-probe\tatomos-probe\tusr/lib/atomos\trelease-probe\ttested\n";
        assert_eq!(
            tested(table).expect("read"),
            [
                ("atomos-signer".to_owned(), "release".to_owned()),
                ("atomos-probe".to_owned(), "release-probe".to_owned())
            ]
        );
        assert!(tested("a\tb\tc\trelease\n").is_err());
    }

    /// Verifies: REQ-CI-784. Technique: fault-injection. Oracle: the cause
    /// named.
    #[test]
    fn a_set_that_cannot_be_built_as_its_sources_say_is_refused_naming_why() {
        // Technique: error guessing, one cause a case; oracle: the cause
        // named.
        assert_eq!(
            of(&without(TABLE)),
            Err(Unread::File(format!("{TABLE} is not there")))
        );
        assert_eq!(of(&without(CLI)), Err(Unread::NoCommandLine));
        assert_eq!(
            of(&release(
                "atomos-clocks\tatomos-other\tusr/bin\trelease\tdesktop\n"
            )),
            Err(Unread::Unlisted {
                program: "atomos-clocks".to_owned(),
                package: "atomos-other".to_owned()
            })
        );
        assert_eq!(
            of(&release(
                "atomos-manual-build\tatomos-manual-build\tusr/lib/atomos\trelease\tbeside\n"
            )),
            Err(Unread::Twice {
                program: "atomos-manual-build".to_owned(),
                first: "beside",
                second: "release-tool"
            })
        );
        let mut toolless = release(TABLE_TEXT);
        toolless.insert(
            "crates/atomos-maker/Cargo.toml",
            "[package]\nname = \"atomos-maker\"\n\n[package.metadata.atomos]\nhost = \"release-tool\"\n",
        );
        assert_eq!(
            of(&toolless),
            Err(Unread::NoTool("atomos-maker".to_owned()))
        );
        // A manifest the workspace's one reader of Cargo's files refuses --
        // no TOML, no UTF-8, a program's fact under a dotted key, which a
        // reader of TOML alone would take for a tool -- refuses the set,
        // naming the manifest.
        for refused in [
            &b"[package\n"[..],
            &[0xff_u8][..],
            &b"[package]\nname = \"atomos-shell\"\nmetadata.atomos.host = \"release-tool\"\n"[..],
        ] {
            let mut unread = release(TABLE_TEXT);
            unread.insert("crates/atomos-shell/Cargo.toml", refused);
            assert!(
                matches!(
                    of(&unread),
                    Err(Unread::Manifest { path, .. }) if path == "crates/atomos-shell/Cargo.toml"
                ),
                "{refused:?}"
            );
        }
        for (refused, said) in [
            (
                Unread::Manifest {
                    path: "crates/atomos-a/Cargo.toml".to_owned(),
                    why: "line 1".to_owned(),
                },
                "crates/atomos-a/Cargo.toml cannot be read as the workspace reads a manifest: line 1",
            ),
            (
                Unread::NoTool("atomos-maker".to_owned()),
                "atomos-maker declares host = \"release-tool\" and builds no program",
            ),
            (
                Unread::NoCommandLine,
                "crates/atomos-cli/Cargo.toml, the package the Debian package is, builds no program",
            ),
        ] {
            assert_eq!(atomos_error::said(&refused), said);
        }
    }

    #[test]
    fn a_line_of_the_table_that_is_no_program_s_row_is_refused_by_its_place() {
        // Technique: error guessing, one form a case; oracle: the line
        // said, counting from one.
        for (text, line) in [
            ("a\tb\tc\trelease\tdesktop\nno tabs\n", 2),
            ("a\tb\tc\trelease\n", 1),
            ("a\tb\tc\trelease\tdesktop\textra\n", 1),
            ("a\t\tc\trelease\tdesktop\n", 1),
            ("a b\tb\tc\trelease\tdesktop\n", 1),
            ("a\tb\tc\trelease\tsomewhere\n", 1),
            ("\n", 1),
        ] {
            let refused = released(text).expect_err(text);
            assert!(
                matches!(&refused, Unread::Row { line: at, .. } if *at == line),
                "{text:?}: {refused:?}"
            );
            assert!(
                atomos_error::said(&refused).starts_with(&format!("line {line} of {TABLE}, ")),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    #[test]
    fn the_files_of_a_workspace_are_its_crates_manifests_programs_and_the_table() {
        // Technique: example on a directory of the test's own; oracle: the
        // tree the deps stage reads from the index holds the same paths.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        for (path, text) in [
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\n",
            ),
            ("crates/atomos-a/src/main.rs", "fn main() {}\n"),
            (
                "crates/atomos-b/Cargo.toml",
                "[package]\nname = \"atomos-b\"\n",
            ),
            ("crates/atomos-b/src/lib.rs", ""),
            ("crates/atomos-b/tests/fixture/Cargo.toml", "not read"),
            ("crates/README", "a file, no crate"),
            (
                "crates/desktop/apps/clocks/atomos-d/Cargo.toml",
                "[package]\nname = \"atomos-d\"\n",
            ),
            (
                "crates/desktop/apps/clocks/atomos-d/src/main.rs",
                "fn main() {}\n",
            ),
            ("crates/desktop/apps/clocks/po/x.po", "no crate"),
            ("crates/a/b/c/d/atomos-e/Cargo.toml", "deeper than a place"),
            (TABLE, "# none\n"),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        let tree = files(root).expect("read");
        let paths: Vec<&str> = tree.under(&[""]).map(|(path, _)| path).collect();
        assert_eq!(
            paths,
            [
                "crates/atomos-a/Cargo.toml",
                "crates/atomos-a/src/main.rs",
                "crates/atomos-b/Cargo.toml",
                TABLE,
                "crates/desktop/apps/clocks/atomos-d/Cargo.toml",
                "crates/desktop/apps/clocks/atomos-d/src/main.rs",
            ]
        );
        let none = tempfile::tempdir().expect("a directory of the test's own");
        assert!(
            matches!(files(none.path()), Err(Unread::File(why)) if why.contains("crates cannot be read")),
        );
        // A manifest's place a directory: it is there, and cannot be read.
        std::fs::create_dir_all(root.join("crates/atomos-c/Cargo.toml")).expect("made");
        assert!(
            matches!(files(root), Err(Unread::File(why)) if why.contains("atomos-c/Cargo.toml cannot be read")),
        );
    }

    /// Verifies: REQ-CI-784. Technique: equivalence of two declarations of
    /// one set, each in its place. Oracle: cargo-deb's assets, as the
    /// package is made.
    ///
    /// The Debian package ships, among its assets, exactly the release
    /// set's command line and the programs the table puts beside it:
    /// cargo-deb reads its assets from the manifest as written, so they stay
    /// a list there, held to the set the release builds.
    #[test]
    fn the_debian_package_s_assets_are_the_set_s_command_line_and_the_programs_beside_it() {
        // The checkout's crates, beneath which every file the set is read
        // from lies.
        let crates = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates"));
        let root = crates.parent().expect("the checkout the crates are in");
        let tree = files(root).unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
        let shipped: BTreeSet<(String, Kind)> = assets(&tree)
            .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)))
            .into_iter()
            .map(|program| (program.program, program.kind))
            .collect();
        let set: BTreeSet<(String, Kind)> = of(&tree)
            .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)))
            .into_iter()
            .filter(|program| program.kind.packaged())
            .map(|program| (program.program, program.kind))
            .collect();
        assert_eq!(shipped, set);
        assert!(shipped.contains(&("atomos".to_owned(), Kind::CommandLine)));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-784. Technique: property. Oracle: a row
        /// written is read back as it was.
        #[test]
        fn any_table_is_read_or_refused_and_a_row_written_is_read_back(
            text in ".{0,200}",
            program in "[a-z-]{1,12}",
            package in "[a-z-]{1,12}",
            profile in prop::sample::select(vec!["release", "release-compositor"]),
            set in prop::sample::select(vec!["desktop", "preview", "beside", "none"]),
        ) {
            // Technique: property; oracle: no panic on any text, and a row
            // as the table's derivation writes it read back as that row --
            // taken where the release builds it, with its profile.
            let _ = released(&text);
            let line = format!("{program}\t{package}\tusr/bin\t{profile}\t{set}\n");
            let listed = |kind| Listed {
                program: program.clone(),
                package: package.clone(),
                directory: "usr/bin".to_owned(),
                profile: profile.to_owned(),
                kind,
            };
            let expected = match set {
                "desktop" => vec![listed(Kind::Desktop)],
                "beside" | "preview" => vec![listed(Kind::Beside)],
                _ => Vec::new(),
            };
            prop_assert_eq!(released(&line).expect("read"), expected);
        }
    }
}
