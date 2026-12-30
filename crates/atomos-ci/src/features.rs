// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build features` and `validate features`: what cargo
//! resolves --
//! the features each build root turns on in each crate it builds --
//! written down where `atomos-epoch` reads it (decision 0159's amendment of
//! 2026-12-22, CONTRIBUTING.md §13).
//!
//! Cargo unifies a crate's features across what one build links, so a
//! member's manifest can change the code of a crate an epoch takes in
//! without a file beneath that epoch changing. A build script may run no
//! program to ask cargo (§3); the driver runs cargo already, so the
//! resolution is read here and checked in, and the build scripts read the
//! file. The build roots: the workspace, the workspace with its tests'
//! dependencies, the release -- every program the release builds in its
//! one cargo invocation of the release profile ([`crate::release::set`]),
//! whose features cargo unifies across all of them -- and each program whose build works out a
//! cache epoch -- whose tree holds `atomos-epoch` -- each as `cargo tree`
//! resolves it. Beside them, the hash of what cargo resolves from: the
//! workspace's manifest, the lock and every member's manifest. The file's
//! form, its writer and that hash are `atomos-cargo`'s, the leaf the build
//! scripts read it with (`atomos_cargo::resolved`), so that the two cannot
//! drift. And beside the file, the release set itself
//! ([`crate::release::set::PATH`]): what the release's one entry point
//! builds and its shell steps read, so that the root and the build are one
//! set.
//!
//! `build features` writes both files. The resolved features are a
//! derived file (`ci/generated.tsv`), held to their derivation by `cargo
//! xtask validate derived` and the `deps` stage's job of the derived files
//! ([`crate::derive`]), which ask [`generated`] here. The release set is
//! no such file -- a stale one would change what the release builds -- and
//! is judged: `validate features` writes nothing and fails where it
//! differs, byte for byte, in the same job.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::{Argument, Command, Example, Flag, Invocation, Kind};
use atomos_cargo::resolved::{self, NONE, PATH, Resolved};
use atomos_output::Output;

use crate::deps::metadata::{self, Members};
use crate::process::{self, Program};
use crate::release::set;
use crate::task::grammar::TASK_EXITS;
use crate::task::{Misread, optional};

/// `--workspace`: the workspace whose resolution is meant.
pub static WORKSPACE: Flag = Flag::long(
    "workspace",
    "the workspace at DIRECTORY, not the repository the working directory is in",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `build features`: both files written, attached beneath `build`.
pub static BUILD_FEATURES: Command = Command {
    description: "Asks cargo what each build root of the workspace turns on in each crate it \
                  builds -- the workspace, the workspace with its tests' dependencies, the \
                  release's one invocation and each program whose build works out a cache \
                  epoch -- and writes it, with the hash of what cargo resolves from, where \
                  atomos-epoch reads it; and writes the release set beside it.",
    flags: &[&WORKSPACE],
    examples: &[Example {
        line: "cargo xtask build features",
        says: "both files written for the repository the working directory is in",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "features",
        "Write the features each build root turns on, and the release set",
    )
};

/// `validate features`: the release set held to what the driver derives,
/// attached beneath `validate`.
pub static VALIDATE_FEATURES: Command = Command {
    description: "Writes nothing, and fails where the release set is not what the driver \
                  derives from the table of programs, byte for byte, naming the first lines \
                  that differ: the deps stage's check. The resolved features beside it are \
                  validate derived's.",
    flags: &[&WORKSPACE],
    examples: &[Example {
        line: "cargo xtask validate features",
        says: "the release set held to the table of programs now",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "features",
        "Hold the release set to what the driver derives",
    )
};

/// The crate a program's tree holds when its build works out a cache
/// epoch: the build scripts' build-dependency crate (§5d rule 8).
pub const EPOCH: &str = "atomos-epoch";

/// The root the release set is recorded under: the one the publication's
/// precondition reads ([`crate::release::held::ROOT`]).
pub const RELEASE: &str = crate::release::held::ROOT;

/// How long one question to cargo may take: `cargo tree` of the whole
/// workspace answers in well under a second.
const WITHIN: Duration = Duration::from_secs(120);

/// Why the resolution could not be read or written down.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Cargo could not be run.
    #[error("cargo could not be asked")]
    Asked(#[from] process::Error),
    /// Cargo refused.
    #[error("{asked} failed: {said}")]
    Refused {
        /// What was asked.
        asked: String,
        /// What cargo said.
        said: String,
    },
    /// The workspace's members could not be asked of cargo, by the one
    /// reader of `cargo metadata` ([`crate::deps::metadata`]).
    #[error("the workspace's members could not be read")]
    Metadata(#[from] metadata::Error),
    /// What cargo resolved holds a field the file's form cannot write
    /// (`written`).
    #[error("what cargo resolves cannot be written as {PATH}'s rows")]
    Unwritable(#[source] atomos_tsv::Unwritable),
    /// A line of `cargo tree`'s answer that is no package and its features.
    #[error("line {line} of {asked}'s answer, {text:?}, is no package and its features")]
    Tree {
        /// What was asked.
        asked: String,
        /// Which line, counting from one.
        line: usize,
        /// What it says.
        text: String,
    },
    /// A member's manifest outside the workspace's directory.
    #[error("{} is no file of the workspace at {}", manifest.display(), root.display())]
    Outside {
        /// The manifest.
        manifest: PathBuf,
        /// The workspace's directory.
        root: PathBuf,
    },
    /// The release set could not be read from the workspace.
    #[error("the release set could not be read")]
    Set(#[from] set::Unread),
    /// A file is not there, where a check looks for it.
    #[error("{path} is not there; `cargo xtask build features` writes it")]
    Absent {
        /// The file, from the workspace's directory.
        path: &'static str,
    },
    /// A file is not what the driver derives.
    #[error(
        "{path} is not what the driver derives from this workspace's lock, manifests and table \
         of programs, byte for byte; `cargo xtask build features` writes it anew (decision \
         0159){lines}"
    )]
    Differs {
        /// The file, from the workspace's directory.
        path: &'static str,
        /// The first lines only the file holds, each after `- `, then those
        /// only cargo's resolution does, each after `+ `, a line each.
        lines: String,
    },
    /// A file the inputs are read from that cannot be read.
    #[error(transparent)]
    Inputs(#[from] atomos_cargo::Unread),
    /// A file that could not be read or written.
    #[error("{} could not be {done}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// `read` or `written`.
        done: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// `cargo tree --prefix none --format '{p}\t{f}'`'s answer, read by the
/// one reader of it (`atomos_cargo::tree`): each crate it builds as `name
/// version`, with the features the root turns on in it, comma-separated,
/// or [`NONE`] -- each pair once. A crate built two ways in one root, for
/// the target and for a build script, has a row each way.
///
/// # Errors
///
/// [`Error::Tree`] for a line that is neither empty nor a package and its
/// features.
pub fn rows(asked: &str, answer: &str) -> Result<BTreeSet<(String, String)>, Error> {
    let read = atomos_cargo::tree::read(answer).map_err(|refused| Error::Tree {
        asked: asked.to_owned(),
        line: refused.line,
        text: refused.text,
    })?;
    Ok(read
        .into_iter()
        .map(|row| {
            let features = if row.features.is_empty() {
                NONE.to_owned()
            } else {
                row.features
            };
            (row.package, features)
        })
        .collect())
}

/// What the driver writes of the workspace at `root`: what `cargo`
/// resolves in each build root, as [`PATH`] says it, and the release set,
/// as [`set::PATH`] says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generated {
    /// The resolved features' text.
    pub resolved: String,
    /// The release set's text.
    pub set: String,
}

/// What `cargo` resolves in the workspace at `root`, and the release set
/// it resolves the root `release` of, as the two files say them.
///
/// # Errors
///
/// [`Error`], where cargo cannot be asked or its answer read, or the
/// release set cannot be read.
pub fn generated(root: &Path, cargo: &Program) -> Result<Generated, Error> {
    let ask = |arguments: &[&str]| -> Result<String, Error> {
        let program = cargo
            .clone()
            .args(arguments)
            .args(["--frozen", "--offline"])
            .current_dir(root);
        let said = program.output(WITHIN)?;
        if !said.exit.success() {
            return Err(Error::Refused {
                asked: program.said(),
                said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&said.output).into_owned())
    };
    let metadata = metadata::members(root, "the workspace", cargo)?;
    let members = members(&metadata)?;

    let tree = |arguments: &[&str]| -> Result<BTreeSet<(String, String)>, Error> {
        let mut asked = vec!["tree", "--prefix", "none", "--format", "{p}\t{f}"];
        asked.extend_from_slice(arguments);
        rows(&asked.join(" "), &ask(&asked)?)
    };
    // The release: every package of its one invocation of the release
    // profile asked together, as the release builds them -- cargo unifies
    // their features as it does in that build, which equals no other root.
    // A program of another profile, the compositor's, is built in an
    // invocation of its own and is no part of it.
    let release = set::of(&set::files(root)?)?;
    let together = set::together(&release);
    let mut asked = vec!["--edges", "normal,build"];
    for (package, _) in set::packages(&together) {
        asked.extend(["--package", package]);
    }
    let mut roots: Vec<(String, BTreeSet<(String, String)>)> = vec![
        (
            "workspace".to_owned(),
            tree(&["--workspace", "--edges", "normal,build"])?,
        ),
        (
            resolved::WITH_TESTS.to_owned(),
            tree(&["--workspace", "--edges", "normal,build,dev"])?,
        ),
        (RELEASE.to_owned(), tree(&asked)?),
    ];
    // The programs whose build can hold the epochs' crate: those the
    // workspace's tree, inverted at it, names -- the whole workspace turns
    // on every feature one program's build does, so none is missed -- and
    // of them, those whose own tree holds it.
    let linking: BTreeSet<String> =
        tree(&["--workspace", "--edges", "normal,build", "--invert", EPOCH])?
            .into_iter()
            .filter_map(|(package, _)| package.split(' ').next().map(str::to_owned))
            .collect();
    let mut programs: Vec<&str> = metadata
        .members()
        .filter(|package| linking.contains(&package.name) && package.is_program())
        .map(|package| package.name.as_str())
        .collect();
    programs.sort_unstable();
    for program in programs {
        let rows = tree(&["--package", program, "--edges", "normal,build"])?;
        if rows
            .iter()
            .any(|(package, _)| package.split(' ').next() == Some(EPOCH))
        {
            roots.push((program.to_owned(), rows));
        }
    }
    written(&Resolved {
        inputs: resolved::inputs(Path::new(&metadata.workspace_root), &members)?,
        roots: roots
            .into_iter()
            .map(|(root, rows)| (root, rows.into_iter().collect()))
            .collect(),
    })
    .map(|resolved| Generated {
        resolved,
        set: set::written(&release),
    })
}

/// `resolved` in the file's form, by its one writer
/// (`atomos_cargo::resolved`).
///
/// # Errors
///
/// [`Error::Unwritable`] for a field the form cannot hold: empty, holding
/// a tab or a line's end, or a root's name that begins with `#`. No answer
/// of cargo's makes one -- the tree's reader refuses an empty package and
/// splits at the tab, and the roots are the generator's names and members'
/// -- so the refusal tells a writer apart from what was read.
fn written(resolved: &Resolved) -> Result<String, Error> {
    resolved.written().map_err(Error::Unwritable)
}

/// The directories of the members `metadata` says, each from the
/// workspace's directory, in cargo's order.
fn members(metadata: &Members) -> Result<Vec<PathBuf>, Error> {
    let root = Path::new(&metadata.workspace_root);
    let mut members = Vec::new();
    for package in metadata.members() {
        let manifest = Path::new(&package.manifest_path)
            .strip_prefix(root)
            .map_err(|_| Error::Outside {
                manifest: PathBuf::from(&package.manifest_path),
                root: root.to_path_buf(),
            })?;
        members.push(manifest.parent().unwrap_or(manifest).to_path_buf());
    }
    Ok(members)
}

/// The lines of `one` that `other` does not hold, the first few: what a
/// check says of a file that differs.
fn apart(one: &str, other: &str, most: usize) -> Vec<String> {
    let held: BTreeSet<&str> = other.lines().collect();
    one.lines()
        .filter(|line| !held.contains(line))
        .take(most)
        .map(str::to_owned)
        .collect()
}

/// `cargo xtask build features` and `validate features [--workspace
/// <DIRECTORY>]`, run: `build features` writes both files, `validate
/// features` holds the release set ([`check`]); 0 written or as derived, 1
/// cargo that cannot be asked, a file that cannot be read or written or a
/// release set that differs. The workspace is the repository's the driver
/// was started in where none is named.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let write = std::ptr::eq(invocation.command(), &raw const BUILD_FEATURES);
    let named: Option<PathBuf> = optional(invocation, &WORKSPACE)?;
    let found = named.map_or_else(
        || crate::repository::root(&std::env::current_dir().unwrap_or_default()),
        Ok,
    );
    let root = match found {
        Ok(root) => root,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return Ok(ExitCode::FAILURE);
        }
    };
    // The cargo that runs the driver, as a person's own cargo would.
    let cargo = Program::new(std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")));
    let said = if write {
        regenerate(&root, &cargo)
    } else {
        check(&root)
    };
    Ok(match said {
        Ok(said) => {
            output.note(&said);
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    })
}

/// The release set of the workspace at `root` held to what the driver
/// derives, byte for byte, as the deps stage's job of the derived files
/// holds it ([`crate::deps::derived`]): what is said of it. The resolved
/// features beside it are `cargo xtask validate derived`'s
/// ([`crate::derive`]).
///
/// # Errors
///
/// [`Error`], [`Error::Absent`] and [`Error::Differs`] among it.
pub fn check(root: &Path) -> Result<String, Error> {
    let fresh = set::written(&set::of(&set::files(root)?)?);
    held_to(root, set::PATH, &fresh, false)
}

/// Both files of the workspace at `root` written where they are not what
/// the driver derives: what is said of them, a line a file, in [`PATH`]'s
/// and then [`set::PATH`]'s order.
///
/// # Errors
///
/// Cargo could not be asked, the release set not read, or a file not read
/// or written.
fn regenerate(root: &Path, cargo: &Program) -> Result<String, Error> {
    let Generated { resolved, set } = generated(root, cargo)?;
    let mut said = Vec::new();
    for (name, fresh) in [(PATH, resolved), (set::PATH, set)] {
        said.push(held_to(root, name, &fresh, true)?);
    }
    Ok(said.join("\n"))
}

/// The file `name` of the workspace at `root` written as `fresh`, or held
/// to it: what is said of it.
///
/// # Errors
///
/// [`Error::File`] where it cannot be read or written, and where it is
/// held, [`Error::Absent`] and [`Error::Differs`].
fn held_to(root: &Path, name: &'static str, fresh: &str, write: bool) -> Result<String, Error> {
    let path = root.join(name);
    let held = match std::fs::read_to_string(&path) {
        Ok(held) => Some(held),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(Error::File {
                path,
                done: "read",
                source,
            });
        }
    };
    if held.as_deref() == Some(fresh) {
        return Ok(format!("{name} is what the driver derives, byte for byte"));
    }
    if write {
        std::fs::write(&path, fresh).map_err(|source| Error::File {
            path: path.clone(),
            done: "written",
            source,
        })?;
        return Ok(format!("{name} written anew"));
    }
    let Some(held) = held else {
        return Err(Error::Absent { path: name });
    };
    let mut lines = String::new();
    for (sign, apart) in [('-', apart(&held, fresh, 5)), ('+', apart(fresh, &held, 5))] {
        for line in apart {
            let _ = write!(lines, "\n{sign} {line}");
        }
    }
    Err(Error::Differs { path: name, lines })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::path::PathBuf;

    use atomos_arguments::{Asked as Read, Environment, Refusal};
    use proptest::prelude::{prop, prop_assert_eq, proptest};

    use super::{
        BUILD_FEATURES, Error, NONE, Resolved, WORKSPACE, apart, held_to, members, rows, written,
    };
    use crate::process::Program;

    /// What `line`, read by the driver's tree, asks: whether the files are
    /// written, and the workspace named; or the reader's refusal.
    fn read(line: &str) -> Result<(bool, Option<PathBuf>), atomos_arguments::Error> {
        let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
        match atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        )? {
            Read::Run(invocation) => Ok((
                std::ptr::eq(invocation.command(), &raw const BUILD_FEATURES),
                crate::task::optional(&invocation, &WORKSPACE)
                    .expect("the tree and the reading agree"),
            )),
            other => panic!("{line}: {other:?}"),
        }
    }

    /// Verifies: CLI-020, CLI-024; CONTRIBUTING §13. Technique: partition
    /// (each verb; with and without a workspace, the last of two counting)
    /// and a refusal per kind (a workspace without its directory, an
    /// operand, an option neither takes, a former spelling). Oracle:
    /// specification (the grammar of `build features` and `validate
    /// features` as the module declares it, decision 0285).
    #[test]
    fn a_command_line_of_features_names_its_verb_and_a_workspace() {
        assert_eq!(read("build features").expect("read"), (true, None));
        assert_eq!(
            read("validate features --workspace /w").expect("read"),
            (false, Some(PathBuf::from("/w")))
        );
        assert_eq!(
            read("build features --workspace /a --workspace=/b").expect("read"),
            (true, Some(PathBuf::from("/b")))
        );
        let error = read("validate features /w").expect_err("an operand");
        assert_eq!(error.status, crate::task::USAGE);
        assert_eq!(error.refusal, Refusal::ExtraOperand(OsString::from("/w")));
        for line in [
            "validate features --workspace",
            "validate features --all",
            "features check",
            "features regenerate",
            "feature regenerate",
            "feature verify",
        ] {
            let error = read(line).expect_err(line);
            assert_eq!(error.status, crate::task::USAGE, "{line}");
            assert!(
                matches!(
                    error.refusal,
                    Refusal::Scan(_) | Refusal::UnknownCommand { .. }
                ),
                "{line}: {:?}",
                error.refusal
            );
        }
    }

    /// A workspace in a directory of its own, as Cargo is to read it: its
    /// manifest `manifest`, each of `crates` a package of its directory's
    /// last name, each of `bare` a directory holding no manifest, and each
    /// of `files` a file.
    fn workspace(
        manifest: &str,
        crates: &[&str],
        bare: &[&str],
        files: &[&str],
    ) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        std::fs::write(root.path().join("Cargo.toml"), manifest).expect("written");
        for place in crates {
            let directory = root.path().join(place);
            std::fs::create_dir_all(directory.join("src")).expect("made");
            let name = place
                .rsplit('/')
                .next()
                .unwrap_or(place)
                .trim_start_matches('.');
            std::fs::write(
                directory.join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
            )
            .expect("written");
            std::fs::write(directory.join("src/lib.rs"), "").expect("written");
        }
        for place in bare {
            std::fs::create_dir_all(root.path().join(place)).expect("made");
        }
        for file in files {
            std::fs::write(root.path().join(file), "").expect("written");
        }
        root
    }

    /// A workspace of the oracle: its `members` and `exclude` as written,
    /// its packages, its directories without a manifest, its files.
    type Written = (
        &'static str,
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
    );

    const WORKSPACES: [Written; 15] = [
        (
            "\"crates/z\", \"crates/*\"",
            "",
            &[
                "crates/b",
                "crates/a",
                "crates/.hidden",
                "crates/B",
                "crates/z",
            ],
            &[],
            &["crates/file.txt"],
        ),
        (
            "\"./crates/a/\", \"crates/x/../b\"",
            "",
            &["crates/a", "crates/b"],
            &[],
            &[],
        ),
        (
            "\"crates/*/atomos-*\", \"crates/*/*/atomos-*\", \"crates/*/*/*/atomos-*\"",
            "",
            &[
                "crates/tools/atomos-a",
                "crates/desktop/apps/atomos-b",
                "crates/desktop/apps/clocks/atomos-c",
                "crates/desktop/apps/atomos-a-x",
            ],
            &["crates/tools/data"],
            &[],
        ),
        (
            "\"c/**/atomos-*\"",
            "",
            &["c/atomos-p", "c/d/atomos-q", "c/d/f/atomos-r"],
            &[],
            &[],
        ),
        (
            "\"crates/*\"",
            "\"crates/x\", \"crates/empty/\", \"./crates/g\"",
            &["crates/a", "crates/ab", "crates/x", "crates/g/ga"],
            &["crates/empty"],
            &[],
        ),
        (
            "\"crates/x\", \"crates/a*\"",
            "\"crates/x\", \"crates/a\"",
            &["crates/a", "crates/ab", "crates/x"],
            &[],
            &[],
        ),
        ("\"crates/a\"", "\"crates/*\"", &["crates/a"], &[], &[]),
        ("\"crates/*\"", "", &["crates/a"], &["crates/empty"], &[]),
        ("\"nothing/*\"", "", &["crates/a"], &[], &[]),
        (
            "\"c/[ab]?\", \"c/[!a]z\"",
            "",
            &["c/a1", "c/b2", "c/bz", "c/az"],
            &[],
            &[],
        ),
        ("\"c/[a-c]*\"", "", &["c/a", "c/b", "c/d", "c/cc"], &[], &[]),
        (
            "\"c/**\"",
            "\"c/a/src\", \"c/b/src\"",
            &["c/a", "c/b"],
            &[],
            &[],
        ),
        (
            "\"crates/*\"",
            "\"crates/x/../a\"",
            &["crates/a", "crates/b", "crates/x"],
            &[],
            &[],
        ),
        (
            "\"crates/x/../a\", \"crates/*\"",
            "\"crates/a\"",
            &["crates/a", "crates/b", "crates/x"],
            &[],
            &[],
        ),
        (
            "\"crates/x/../*\"",
            "\"crates/x\"",
            &["crates/a", "crates/x"],
            &[],
            &[],
        ),
    ];

    /// Requirement: the members the cache epochs read without running
    /// cargo are cargo's own -- or the resolved features' inputs this
    /// generator records from cargo's list differ from those a build script
    /// works out from the manifest, and every build takes the file for
    /// stale (the coordinator's ruling of 2026-12-24 on the move's member
    /// globs). Technique: equivalence classes of cargo's expansion -- a
    /// glob in its order, a hidden name, a file, a path and a glob naming
    /// one member, a path made plain, the move's three globs, a range, `**`
    /// between names and last, a `..` in a glob, `exclude` of a directory,
    /// of one without a manifest, of a name only begun alike, of a pattern,
    /// of a path through `..`, an excluded directory named by its path, by
    /// a path through `..`, and a glob finding a directory without a
    /// manifest or nothing. Oracle: `cargo
    /// metadata` of the toolchain the driver runs under.
    #[test]
    fn the_members_atomos_cargo_finds_are_cargo_s_own() {
        let header = "[workspace]\nresolver = \"3\"\n";
        for (written, exclude, crates, bare, files) in WORKSPACES {
            let manifest = format!("{header}members = [{written}]\nexclude = [{exclude}]\n");
            let root = workspace(&manifest, crates, bare, files);
            // The workspace has no lock, and needs none: `--no-deps`
            // resolves nothing, so that the driver's `--locked` refuses
            // nothing here.
            let said = Program::cargo()
                .args([
                    "metadata",
                    "--format-version",
                    "1",
                    "--no-deps",
                    "--offline",
                ])
                .current_dir(root.path())
                .output(super::WITHIN)
                .expect("cargo asked");
            let read = atomos_cargo_workspace::manifest::read(&manifest).expect("read");
            let found = atomos_cargo_workspace::members::found(root.path(), &read);
            if said.exit.success() {
                let cargo_s =
                    members(&crate::deps::metadata::read_members(&said.output).expect("read"))
                        .expect("within");
                assert_eq!(found.ok(), Some(cargo_s), "{manifest}");
            } else {
                assert!(found.is_err(), "{manifest}: cargo refused, {found:?}");
            }
        }
    }

    #[test]
    fn a_tree_is_read_as_each_crate_and_its_features_once() {
        // Technique: example-based; oracle: cargo tree's `{p}` -- name,
        // `v` and version, then a path or `(proc-macro)` -- and `{f}`,
        // features comma-separated, ` (*)` after a crate said again.
        let read = rows(
            "tree",
            "a v0.1.0 (/w/crates/a)\t\n\
             serde_json v1.0.140\tdefault,std\n\
             serde_json v1.0.140\tdefault,std (*)\n\n\
             indoc v2.0.7 (proc-macro)\t\n\
             serde_json v1.0.140\tstd\n",
        )
        .expect("read");
        let expected: BTreeSet<(String, String)> = [
            ("a 0.1.0", NONE),
            ("indoc 2.0.7", NONE),
            ("serde_json 1.0.140", "default,std"),
            ("serde_json 1.0.140", "std"),
        ]
        .into_iter()
        .map(|(package, features)| (package.to_owned(), features.to_owned()))
        .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn a_line_that_is_no_crate_and_its_features_is_refused_by_its_place() {
        // Technique: error guessing, one form a case; oracle: the line said.
        for (answer, line) in [
            ("a v1.0.0\t\nno tab here\n", 2),
            ("\tstd\n", 1),
            ("a 1.0.0\tstd\n", 1),
            ("a v\tstd\n", 1),
            ("a v1.0.0\tstd extra\n", 1),
        ] {
            let refused = rows("tree -p x", answer).expect_err("refused");
            assert!(
                matches!(&refused, Error::Tree { line: at, .. } if *at == line),
                "{answer:?}: {refused:?}"
            );
            assert!(
                atomos_error::said(&refused)
                    .starts_with(&format!("line {line} of tree -p x's answer, ")),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// What cargo resolved is written by the file's one writer, and a
    /// field its form cannot hold is refused, never written.
    ///
    /// Verifies: REQ-CI-6091
    /// Technique: partition -- rows the form holds; a root that is empty,
    /// one that holds a tab, a features' field that holds a line's end.
    /// Oracle: the form of `atomos_cargo::resolved` (a field neither empty
    /// nor holding a tab or a line's end), whose reader reads back what
    /// the writer wrote.
    #[test]
    fn what_cargo_resolves_is_written_by_the_one_writer_or_refused() {
        let of = |root: &str, features: &str| Resolved {
            inputs: 0xff,
            roots: vec![(
                root.to_owned(),
                vec![("serde 1.0.0".to_owned(), features.to_owned())],
            )],
        };
        let text = written(&of("workspace", "std")).expect("its form");
        assert_eq!(
            atomos_cargo::resolved::read(&text).expect("read back"),
            of("workspace", "std")
        );
        for unwritable in [
            of("", "std"),
            of("work\tspace", "std"),
            of("workspace", "s\nd"),
        ] {
            let refused = written(&unwritable).expect_err("refused");
            assert!(matches!(refused, Error::Unwritable(_)), "{refused:?}");
        }
    }

    #[test]
    fn the_lines_one_text_holds_and_the_other_does_not_are_said_first_few() {
        // Technique: example-based; oracle: set difference by lines, in the
        // first text's order, cut at the count asked.
        assert_eq!(apart("a\nb\nc\n", "b\n", 1), ["a"]);
        assert_eq!(apart("a\nb\nc\n", "b\n", 5), ["a", "c"]);
    }

    #[test]
    fn a_file_held_is_said_as_derived_absent_or_apart_and_written_only_when_asked() {
        // Technique: one case per state of the file; oracle: the file's
        // bytes afterwards, and the error named for each state.
        let root = tempfile::tempdir().expect("a directory");
        let refused = held_to(root.path(), "held.tsv", "a\n", false).expect_err("absent");
        assert!(
            matches!(refused, Error::Absent { path: "held.tsv" }),
            "{refused:?}"
        );
        assert!(!root.path().join("held.tsv").exists(), "nothing written");
        assert_eq!(
            held_to(root.path(), "held.tsv", "a\n", true).expect("written"),
            "held.tsv written anew"
        );
        assert_eq!(
            held_to(root.path(), "held.tsv", "a\n", false).expect("as derived"),
            "held.tsv is what the driver derives, byte for byte"
        );
        let refused = held_to(root.path(), "held.tsv", "b\n", false).expect_err("apart");
        assert!(
            matches!(&refused, Error::Differs { path: "held.tsv", lines } if lines == "\n- a\n+ b"),
            "{refused:?}"
        );
        assert_eq!(
            std::fs::read_to_string(root.path().join("held.tsv")).expect("read"),
            "a\n"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_answer_is_read_or_refused_and_a_row_read_is_a_row_written(
            answer in ".{0,200}",
            name in "[a-z_-]{1,10}",
            version in "[0-9]\\.[0-9]{1,2}\\.[0-9]",
            features in prop::collection::btree_set("[a-z_]{1,8}", 0..4),
        ) {
            // Technique: property; oracle: no panic on any text, and the
            // row cargo writes for a crate read back as that crate.
            let _ = rows("tree", &answer);
            let joined = features.iter().cloned().collect::<Vec<_>>().join(",");
            let line = format!("{name} v{version}\t{joined}\n");
            let expected = if joined.is_empty() { NONE.to_owned() } else { joined };
            prop_assert_eq!(
                rows("tree", &line).expect("read"),
                BTreeSet::from([(format!("{name} {version}"), expected)])
            );
        }
    }
}
