// SPDX-License-Identifier: Apache-2.0

//! The checks of the move that build both trees (research
//! `repo-structure.md` §6.3): V5, `cargo metadata` the same, its paths read
//! back through the maps; V6, the same sorted list of tests, of every
//! target and feature; and V11, every release program
//! built after each step, each tree's paths remapped to the one before the
//! move (`--remap-path-prefix`): built in turn with the tree before it in
//! one directory, a program built from nothing T changed keeps its bytes,
//! and one built from what T changed is said with those files; S makes and
//! loses none, and each program whose bytes S changed is said.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use atomos_conformance::domains::in_crate;
use atomos_output::{Outcome, Output};

use super::text;
use super::tree::Tree;
use super::{Restructured, Steps};
use crate::process::Program;

/// How long `cargo metadata` may take.
const METADATA: Duration = Duration::from_secs(600);
/// How long a build of every test, or of every release program, may take.
const BUILD: Duration = Duration::from_secs(7200);

/// One check between the two checkouts: its name, what it holds, and the
/// differences found, none where it held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compared {
    /// `V5`, `V6` or `V11`.
    pub name: &'static str,
    /// What it holds.
    pub holds: &'static str,
    /// What differs, or why it could not be asked; none where it held.
    pub differs: Vec<String>,
    /// What it found that differs by design, each with why.
    pub allowed: Vec<String>,
}

atomos_error::error! {
    /// Why a question of a build could not be answered.
    #[derive(Debug)]
    pub enum Unanswered {
        /// Cargo could not be run.
        #[error("cargo could not be run")]
        Started(#[source] atomos_syscall_process::supervision::Error),
        /// Cargo failed: its command and the last lines it said.
        #[error("{command} failed: {said}")]
        Failed {
            /// The command, as a person types it.
            command: String,
            /// The last lines Cargo said, joined.
            said: String,
        },
        /// `cargo metadata`'s answer is not in its form: the kind of the fault
        /// and where it is, and never the text, which the error would say.
        #[error("cargo metadata's answer is not in its form")]
        Json(#[source] crate::json::Unparsed),
        /// A file of the comparison's own could not be written: the file, and
        /// why.
        #[error("{} could not be written", .0.display())]
        Written(std::path::PathBuf, #[source] std::io::Error),
        /// The tree before the move, or after T alone, could not be written
        /// where the two are built in turn.
        #[error("a tree to be built in turn could not be written")]
        Alone(#[source] super::tree::Error),
        /// The tree after T alone, as built, could not be read back.
        #[error("the tree after T alone could not be read back")]
        Read(#[source] super::tree::Error),
        /// The tree after T alone could not be laid out by rustfmt.
        #[error("the tree after T alone could not be laid out")]
        Formatted(#[source] Box<super::Error>),
    }
}

/// The checks of `only` -- names of
/// [`atomos_task_grammar::restructure::CHECKS`], all of them where it names
/// none -- between the checkout `before` and `after`, the move of it by
/// `steps`, said: whether each held.
#[must_use]
pub fn compared(
    steps: Steps,
    (before, after): (&Path, &Path),
    only: &[&str],
    output: &Output,
) -> bool {
    // Cargo's paths, and the prefixes remapped, are absolute.
    let canonical = |path: &Path| {
        std::fs::canonicalize(path).map_err(|source| super::Error::File(path.to_owned(), source))
    };
    let (before, after) = match (canonical(before), canonical(after)) {
        (Ok(before), Ok(after)) => (before, after),
        (Err(error), _) | (_, Err(error)) => {
            output.error(&atomos_error::said(&error));
            return false;
        }
    };
    let (before, after) = (before.as_path(), after.as_path());
    let restructured = match Tree::read(before)
        .map_err(super::Error::from)
        .and_then(|tree| super::restructured(tree, steps).map_err(super::Error::from))
    {
        Ok(restructured) => restructured,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return false;
        }
    };
    let made = |name: &str| only.is_empty() || only.contains(&name);
    let mut checks = Vec::new();
    if made("V5") {
        checks.push(metadata(before, after, &restructured));
    }
    if made("V6") {
        checks.push(tests(before, after, &restructured, output));
    }
    if made("V11") {
        checks.push(programs(after, &restructured, output));
    }
    let mut held = true;
    for check in &checks {
        let passed = check.differs.is_empty();
        held &= passed;
        output.outcome(
            if passed {
                Outcome::Held
            } else {
                Outcome::Failed
            },
            &format!("{} {}", check.name, check.holds),
            "",
        );
        for line in check.differs.iter().chain(&check.allowed) {
            output.relayed(format!("        {line}"));
        }
    }
    held
}

/// What `cargo` said, run with `arguments` in `directory` with its own
/// build directory and the configuration at `configuration` where one is
/// named, within `within`: its standard output, or why not.
fn asked(
    directory: &Path,
    arguments: &[&str],
    configuration: Option<&str>,
    within: Duration,
) -> Result<String, Unanswered> {
    let mut program = Program::cargo();
    if let Some(configuration) = configuration {
        program = program.args(["--config", configuration]);
    }
    let program = program
        .args(arguments)
        .current_dir(directory)
        .env("CARGO_TARGET_DIR", directory.join("target"))
        .env_remove("RUSTFLAGS");
    let said = program.output(within).map_err(Unanswered::Started)?;
    if said.exit.success() {
        Ok(String::from_utf8_lossy(&said.output).into_owned())
    } else {
        Err(failed(&program, &said.errors))
    }
}

/// `program`'s failure: its command and the last lines of `errors`, what
/// it said on its standard error.
fn failed(program: &Program, errors: &[u8]) -> Unanswered {
    let errors = String::from_utf8_lossy(errors);
    let last: Vec<&str> = errors.lines().rev().take(5).collect();
    Unanswered::Failed {
        command: program.said(),
        said: last.into_iter().rev().collect::<Vec<_>>().join(" / "),
    }
}

/// `text` read back from after the move: its paths through the
/// structure's inverse map, then the tests'.
fn back(restructured: &Restructured, text: &str) -> String {
    let structure = restructured.structure.inverse();
    let tests = restructured.tests.inverse();
    text::relocated(&tests, &text::relocated(&structure, text))
}

/// V5: `cargo metadata` of both, each member read as its name, version,
/// features, targets and dependencies, and every other package as its name
/// and version: the same, the tree after read back.
fn metadata(before: &Path, after: &Path, restructured: &Restructured) -> Compared {
    let arguments = ["metadata", "--format-version", "1"];
    // The tree after is read back before it is projected, so that its
    // lists are sorted by the paths of the tree before.
    let read =
        |directory: &Path, read_back: bool| -> Result<BTreeMap<String, String>, Unanswered> {
            let mut said = asked(directory, &arguments, None, METADATA)?;
            if read_back {
                said = back(restructured, &said);
            }
            projected(&said, &directory.display().to_string())
        };
    let differs = match both(read(before, false), read(after, true)) {
        Ok((was, is)) => differences(&was, &is),
        Err(unanswered) => unanswered,
    };
    Compared {
        name: "V5",
        holds: "cargo metadata the same: every package, member, feature, target and dependency",
        differs,
        allowed: Vec::new(),
    }
}

/// `cargo metadata`'s answer `said`, made in `root`, as one line a package,
/// by its name and version, its paths from `root`: read by the driver's
/// one reader of it ([`crate::deps::metadata`]).
///
/// # Errors
///
/// An answer that is not in its form.
pub fn projected(said: &str, root: &str) -> Result<BTreeMap<String, String>, Unanswered> {
    let metadata = crate::deps::metadata::read(said.as_bytes())
        .map_err(|error| Unanswered::Json(crate::json::Unparsed::of(&error)))?;
    let mut packages = BTreeMap::new();
    for package in &metadata.packages {
        let version = &package.version;
        let projection = match &package.source {
            None => {
                let directory = package.manifest_path.trim_end_matches("Cargo.toml");
                let mut targets: Vec<String> = package
                    .targets
                    .iter()
                    .map(|target| {
                        let source = &target.src_path;
                        format!(
                            "{:?} {} {} {:?}",
                            target.kind,
                            target.name,
                            source.strip_prefix(directory).unwrap_or(source),
                            target.required_features
                        )
                    })
                    .collect();
                targets.sort();
                let mut dependencies: Vec<String> = package
                    .dependencies
                    .iter()
                    .map(|dependency| {
                        format!(
                            "{} {} {:?} {} {:?} {:?}",
                            dependency.name,
                            dependency.req,
                            dependency.kind,
                            dependency.optional,
                            dependency.features,
                            dependency.target
                        )
                    })
                    .collect();
                dependencies.sort();
                let place = directory
                    .strip_prefix(root)
                    .unwrap_or(directory)
                    .trim_matches('/');
                format!(
                    "{version} {place} features {:?} targets {targets:?} dependencies {dependencies:?}",
                    package.features
                )
            }
            Some(source) => format!("{version} {source}"),
        };
        packages.insert(format!("{} {version}", package.name), projection);
    }
    Ok(packages)
}

/// Both answers, or what each that failed said.
fn both<A, B>(
    was: Result<A, Unanswered>,
    is: Result<B, Unanswered>,
) -> Result<(A, B), Vec<String>> {
    match (was, is) {
        (Ok(was), Ok(is)) => Ok((was, is)),
        (was, is) => Err([was.err(), is.err()]
            .into_iter()
            .flatten()
            .map(|error| atomos_error::said(&error))
            .collect()),
    }
}

/// The keys and values `was` and `is` do not share, a sentence each.
fn differences(was: &BTreeMap<String, String>, is: &BTreeMap<String, String>) -> Vec<String> {
    let mut differs = Vec::new();
    for key in was.keys().chain(is.keys()).collect::<BTreeSet<_>>() {
        match (was.get(key), is.get(key)) {
            (Some(a), Some(b)) if a == b => {}
            (Some(a), Some(b)) => differs.push(format!("{key}: {a} before, {b} after")),
            (Some(_), None) => differs.push(format!("{key} is gone")),
            (None, _) => differs.push(format!("{key} is new")),
        }
    }
    differs
}

/// V6: every test of every target, with every feature, listed the same,
/// and the same targets failing to list in both: a target without the test
/// harness runs where it is asked for its list, and one that cannot run on
/// the machine fails the same before the move and after it.
fn tests(before: &Path, after: &Path, restructured: &Restructured, output: &Output) -> Compared {
    let pinned = pinned(&restructured.before);
    let (differs, allowed) = listed_alike(
        listing(before, pinned, output),
        listing(after, pinned, output),
        |text| back(restructured, text),
    );
    Compared {
        name: "V6",
        holds: "the same sorted list of tests, every target with every feature",
        differs,
        allowed,
    }
}

/// Two listings -- each the tests' lists and the targets Cargo said failed,
/// or why it could not be asked -- the one `is` after the move read back by
/// `read_back`: what differs, and the targets that failed before the move.
fn listed_alike(
    was: Result<(String, Vec<String>), Unanswered>,
    is: Result<(String, Vec<String>), Unanswered>,
    read_back: impl Fn(&str) -> String,
) -> (Vec<String>, Vec<String>) {
    let ((was, was_failing), (is, is_failing)) = match both(was, is) {
        Ok(listings) => listings,
        Err(unanswered) => return (unanswered, Vec::new()),
    };
    let counted = |said: &str| -> BTreeMap<String, String> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for line in said
            .lines()
            .filter(|line| line.ends_with(": test") || line.ends_with(": bench"))
        {
            *counts.entry(line.to_owned()).or_default() += 1;
        }
        counts
            .into_iter()
            .map(|(line, count)| (line, count.to_string()))
            .collect()
    };
    let mut differs = differences(&counted(&was), &counted(&read_back(&is)));
    // A target that does not compile lists nothing on either side, so the
    // lists compared would hold without having been read.
    differs.extend(
        was_failing
            .iter()
            .chain(&is_failing)
            .filter(|line| line.starts_with("error: could not compile"))
            .map(|line| format!("the tests cannot be listed: {line}")),
    );
    let is_failing: Vec<String> = is_failing.iter().map(|line| read_back(line)).collect();
    if was_failing != is_failing {
        differs.push(format!(
            "the targets failing differ: {} before, {} after",
            was_failing.join(" "),
            is_failing.join(" ")
        ));
    }
    let allowed = was_failing
        .into_iter()
        .map(|line| format!("fails before the move: {line}"))
        .collect();
    (differs, allowed)
}

/// Every test of the checkout `directory` listed, each target asked
/// whatever another fails: what the lists said, and what Cargo said
/// failed, a line each; or why Cargo could not be run, or what it said
/// where it failed with no target named: a build script, the lock, a
/// manifest, which leave every test unlisted.
fn listing(
    directory: &Path,
    pinned: bool,
    output: &Output,
) -> Result<(String, Vec<String>), Unanswered> {
    sysroot_laid(directory, pinned, output)?;
    let program = Program::cargo()
        .args([
            "test",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--no-fail-fast",
            "--",
            "--list",
            "--format",
            "terse",
        ])
        .current_dir(directory)
        .env("CARGO_TARGET_DIR", directory.join("target"))
        .env_remove("RUSTFLAGS");
    let said = program.output(BUILD).map_err(Unanswered::Started)?;
    // Cargo's own lines: a compile that failed begins its line, a target
    // that failed is named indented; a test's own output -- a build it runs
    // -- says either otherwise.
    let failing: Vec<String> = String::from_utf8_lossy(&said.errors)
        .lines()
        .filter(|line| line.starts_with("error: could not compile") || line.starts_with("    `-p "))
        .map(str::trim)
        .map(str::to_owned)
        .collect();
    if !said.exit.success() && failing.is_empty() {
        return Err(failed(&program, &said.errors));
    }
    Ok((String::from_utf8_lossy(&said.output).into_owned(), failing))
}

/// V11: every release program built three times -- before the move and
/// after T alone, in turn in one directory with one build directory, and
/// after the move -- each build's root and every path its steps moved
/// remapped to the one before. A program built from nothing T changed
/// keeps its bytes, or the check fails; one built from what T changed --
/// the files its build read before the move, as Cargo lists them beside
/// it, whose product part T changed -- is said with those files, a line
/// each night (the coordinator's ruling of 2026-12-24). After S none is
/// made or lost, and each whose bytes S changed is said ([`judged`]).
fn programs(after: &Path, restructured: &Restructured, output: &Output) -> Compared {
    let alone = after.join("target/restructure-alone");
    let kept = alone.join("target/restructure-before");
    let release = |directory: &Path| directory.join("target/release");
    let [before_flags, split_flags, moved] = remapped(restructured, [&alone, after]);
    let pinned = pinned(&restructured.before);
    let mut built_from = BTreeMap::new();
    let built = laid(&alone, &restructured.before)
        .and_then(|()| sysroot_laid(&alone, pinned, output))
        .and_then(|()| built(&alone, &before_flags))
        .and_then(|()| {
            built_from = sources(&release(&alone), &alone);
            copied(&release(&alone), &kept)
        })
        .and_then(|()| laid(&alone, &restructured.split))
        .and_then(|()| {
            super::formatted(&alone).map_err(|error| Unanswered::Formatted(Box::new(error)))
        })
        .and_then(|()| built(&alone, &split_flags))
        .and_then(|()| sysroot_laid(after, pinned, output))
        .and_then(|()| built(after, &moved))
        .and_then(|()| Tree::read(&alone).map_err(Unanswered::Read));
    let (differs, allowed) = match built {
        Err(why) => (vec![atomos_error::said(&why)], Vec::new()),
        Ok(split) => {
            let changed = changed_by_t(&restructured.before, &split, &restructured.tests);
            judged(
                [&kept, &release(&alone), &release(after)],
                &touched(built_from, &changed),
            )
        }
    };
    Compared {
        name: "V11",
        holds: "every release program built after each step, T changing none built from nothing it changed, none made or lost by S, each S changed said",
        differs,
        allowed,
    }
}

/// The flags of the three builds V11 compares -- before the move and after
/// T alone, both in the directory `alone`, and after the move, in `after`
/// -- each remapping its directory's root and every path its steps moved
/// to the one before, so that a program's panics say the paths before the
/// move. Of T's moves only a leaf module made a folder is compiled into a
/// program: the tests' files and regressions are not.
fn remapped(restructured: &Restructured, [alone, after]: [&Path; 2]) -> [Vec<String>; 3] {
    let root = |directory: &Path| format!("--remap-path-prefix={}=/atomos", directory.display());
    let leaves: Vec<(&str, &str)> = restructured
        .tests
        .moves()
        .filter(|(was, is)| was != is && is.ends_with("/mod.rs"))
        .collect();
    let split_flags = std::iter::once(root(alone))
        .chain(
            leaves
                .iter()
                .map(|(was, is)| format!("--remap-path-prefix={is}={was}")),
        )
        .collect();
    let moved = std::iter::once(root(after))
        .chain(
            restructured
                .structure
                .moves()
                .map(|(was, is)| format!("--remap-path-prefix={is}={was}")),
        )
        .chain(leaves.iter().map(|(was, is)| {
            let is = restructured.structure.image(is);
            format!("--remap-path-prefix={is}={was}")
        }))
        .collect();
    [vec![root(alone)], split_flags, moved]
}

/// The programs of three builds judged, each a directory of them -- before
/// the move and after T alone, built in turn in one directory, and after
/// the move -- where `touched` are the programs built from what T changed,
/// each with those files: a program made or lost by a step, or whose bytes
/// T changed though it is built from nothing T changed, fails; each program
/// `touched` names is said, with whether its bytes changed and the files,
/// and each whose bytes S changed. After S the bytes cannot be the same: S
/// changes every moved crate's identity (`-C metadata`, made of its path
/// from the workspace's root), which `TypeId`s and symbols' hashes are made
/// of.
fn judged(
    [before, split, after]: [&Path; 3],
    touched: &BTreeMap<String, Vec<String>>,
) -> (Vec<String>, Vec<String>) {
    let (before, split, after) = (programs_in(before), programs_in(split), programs_in(after));
    let mut differs = Vec::new();
    let mut said = Vec::new();
    for (step, was, is, exact) in [("T", &before, &split, true), ("S", &split, &after, false)] {
        for (name, ours) in was {
            match is.get(name) {
                None => differs.push(format!("{name} is a program only before the move")),
                Some(theirs) if theirs != ours && exact && !touched.contains_key(name) => {
                    differs.push(format!(
                        "{name} differs after T, though it is built from nothing T changed"
                    ));
                }
                Some(_) if exact => {}
                Some(theirs) if theirs != ours => said.push(format!("{name} differs after {step}")),
                Some(_) => {}
            }
        }
    }
    let new = split
        .keys()
        .filter(|name| !before.contains_key(*name))
        .chain(after.keys().filter(|name| !split.contains_key(*name)));
    differs.extend(new.map(|name| format!("{name} is a program only after the move")));
    // The programs built from what T changed: the night's record of them.
    let group = touched.iter().map(|(name, files)| {
        let bytes = if before.get(name) == split.get(name) {
            "keeps its bytes"
        } else {
            "differs"
        };
        format!(
            "{name} is built from what T changed and {bytes} after T: {}",
            files.join(", ")
        )
    });
    (differs, group.chain(said).collect())
}

/// Every program in `release`, a build's release directory of the checkout
/// `root`, by its name: the files of the checkout its build read, as Cargo
/// lists them beside it (`<program>.d`: every source of every crate it
/// links, and what each build script says it reads), each from the
/// checkout's root. A program without its list reads nothing, so that it
/// is held to its bytes.
fn sources(release: &Path, root: &Path) -> BTreeMap<String, BTreeSet<String>> {
    let prefix = format!("{}/", root.display());
    runnable(release)
        .into_iter()
        .map(|program| {
            let name = program
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let mut listed = program.into_os_string();
            listed.push(".d");
            let text = std::fs::read_to_string(&listed).unwrap_or_default();
            (name, dependencies(&text, &prefix))
        })
        .collect()
}

/// The files a dependency list of Cargo's names below `prefix`, each with
/// the prefix taken off: Make's rule, a target, `: ` and the files, a space
/// in a name escaped.
fn dependencies(text: &str, prefix: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.split_once(": "))
        .flat_map(|(_, files)| {
            files
                .replace("\\ ", "\0")
                .split_whitespace()
                .map(|file| file.replace('\0', " "))
                .collect::<Vec<_>>()
        })
        .filter_map(|file| file.strip_prefix(prefix).map(str::to_owned))
        .collect()
}

/// The files of the tree `before` whose product part T changed, by their
/// paths before it: what a build compiles of a Rust file ([`compiled`]),
/// any other file's whole text, as `split`, the tree after T alone as it
/// is built, holds it where T's map `tests` puts it.
fn changed_by_t(before: &Tree, split: &Tree, tests: &super::map::Map) -> BTreeSet<String> {
    before
        .iter()
        .filter(|(path, entry)| {
            let is = split.get(&tests.image(path));
            match (entry.text(), is.and_then(super::tree::Entry::text)) {
                (Some(was), Some(now)) if text::extended(path, "rs") => {
                    compiled(was) != compiled(now)
                }
                _ => is != Some(*entry),
            }
        })
        .map(|(path, _)| path.to_owned())
        .collect()
}

/// What a build compiles of `text`, a Rust file: its product part, without
/// its test module ([`super::tests_modules::product`]), and without the
/// lines that are a comment alone, which no program holds -- a doc link T
/// rewrote changes no program. A line that begins inside a string is the
/// string's value and stays; a line of code with a comment after it stays
/// whole.
fn compiled(text: &str) -> String {
    use super::lexer::Start;
    let product = super::tests_modules::product(text);
    let starts = super::lexer::starts(&product);
    product
        .lines()
        .zip(starts)
        .filter(|(line, start)| match start {
            Start::String => true,
            Start::Comment => false,
            Start::Code(_) => !line.trim_start().starts_with("//"),
        })
        .map(|(line, _)| line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Each program of `built_from` built from a file of `changed`, with those
/// files: a file its list names, or one below a directory it names.
fn touched(
    built_from: BTreeMap<String, BTreeSet<String>>,
    changed: &BTreeSet<String>,
) -> BTreeMap<String, Vec<String>> {
    built_from
        .into_iter()
        .filter_map(|(program, files)| {
            let hit: Vec<String> = changed
                .iter()
                .filter(|path| {
                    files.iter().any(|file| {
                        *path == file
                            || path.starts_with(&format!("{}/", file.trim_end_matches('/')))
                    })
                })
                .cloned()
                .collect();
            (!hit.is_empty()).then_some((program, hit))
        })
        .collect()
}

/// `tree` written into `directory`, over what an earlier build in turn left
/// there.
fn laid(directory: &Path, tree: &Tree) -> Result<(), Unanswered> {
    let earlier = Tree::read(directory).unwrap_or_default();
    tree.write(directory, &earlier).map_err(Unanswered::Alone)
}

/// The programs of `release`, a build's release directory, copied into
/// `kept`, emptied first: the next build in the same directory replaces
/// them.
fn copied(release: &Path, kept: &Path) -> Result<(), Unanswered> {
    std::fs::remove_dir_all(kept)
        .or_else(|error| {
            (error.kind() == std::io::ErrorKind::NotFound)
                .then_some(())
                .ok_or(error)
        })
        .and_then(|()| std::fs::create_dir_all(kept))
        .map_err(|source| Unanswered::Written(kept.to_owned(), source))?;
    for program in runnable(release) {
        let to = kept.join(program.file_name().unwrap_or_default());
        std::fs::copy(&program, &to).map_err(|source| Unanswered::Written(to.clone(), source))?;
    }
    Ok(())
}

/// Whether the workspace `tree` pins its sysroot's components: a `.pin`
/// in the `data/` of the sysroot's crate ([`crate::sysroot::PINS`]), flat
/// or under its place ([`atomos_conformance::domains::in_crate`]) -- for a
/// tree before the move, read by a program built before it or after it,
/// and for every tree the move makes of it, which pin what it pins.
fn pinned(tree: &Tree) -> bool {
    in_crate(crate::sysroot::PINS).is_some_and(|pins| {
        tree.paths().any(|path| {
            Path::new(path)
                .extension()
                .is_some_and(|extension| extension == "pin")
                && in_crate(path).is_some_and(|krate| {
                    krate.folder == pins.folder
                        && krate
                            .within
                            .strip_prefix(pins.within)
                            .is_some_and(|rest| rest.starts_with('/'))
                })
        })
    })
}

/// The sysroot of the checkout `directory` laid in its own build directory
/// before anything there compiles against it, where its workspace pins one
/// (`pinned`) -- as the driver lays it before a stage that compiles
/// ([`crate::sysroot`]): checked, and laid where it is not its pins.
fn sysroot_laid(directory: &Path, pinned: bool, output: &Output) -> Result<(), Unanswered> {
    if !pinned {
        return Ok(());
    }
    ready(
        directory,
        [
            crate::sysroot::checking(directory),
            crate::sysroot::laying(directory),
        ],
        output,
    )
}

/// The check, then -- where it says the sysroot is not its pins -- the
/// step that makes it hold, by the driver's own [`crate::sysroot::laid`],
/// each run in `directory` with its own build directory; what they said is
/// the driver's to say, through `output`. Why not, where the check failed
/// otherwise or the step failed: the two programs, as a person types them.
fn ready(directory: &Path, [check, step]: [Program; 2], output: &Output) -> Result<(), Unanswered> {
    let own = |program: Program| {
        program
            .env("CARGO_TARGET_DIR", directory.join("target"))
            .env_remove("RUSTFLAGS")
    };
    let (check, step) = (own(check), own(step));
    match crate::sysroot::laid((&check, &step), false, output) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Unanswered::Failed {
            command: format!(
                "{}, then {} where it is not its pins",
                check.said(),
                step.said()
            ),
            said: "the sysroot is not laid: the check, or the laying, said why above".to_owned(),
        }),
        Err(error) => Err(Unanswered::Started(error)),
    }
}

/// Every release program of the checkout `directory` built, with `flags`.
fn built(directory: &Path, flags: &[String]) -> Result<(), Unanswered> {
    let arguments = ["build", "--release", "--workspace", "--bins"];
    let configuration = flagged(directory, flags)?;
    asked(directory, &arguments, Some(&configuration), BUILD).map(drop)
}

/// A configuration of Cargo's that gives rustc `flags`, written into the
/// build directory of the checkout `directory`. The flags are one argument
/// file of rustc's (`@path`, a line each): Cargo hands every flag to each
/// build script in one variable, and a thousand remapped paths pass what
/// the kernel lets one variable hold (`E2BIG`). The file is a `cfg(all())`
/// target's flag, which Cargo joins with the target's own the workspace
/// configures, where `build.rustflags` would be passed over. Its path,
/// which `--config` takes.
fn flagged(directory: &Path, flags: &[String]) -> Result<String, Unanswered> {
    let target = directory.join("target");
    let arguments = target.join("restructure-flags.txt");
    let configuration = target.join("restructure-flags.toml");
    let written = |path: &Path, text: String| {
        std::fs::create_dir_all(&target)
            .and_then(|()| std::fs::write(path, text))
            .map_err(|source| Unanswered::Written(path.to_owned(), source))
    };
    let mut lines = flags.join("\n");
    lines.push('\n');
    written(&arguments, lines)?;
    written(
        &configuration,
        format!(
            "[target.'cfg(all())']\nrustflags = [{:?}]\n",
            format!("@{}", arguments.display())
        ),
    )?;
    Ok(configuration.display().to_string())
}

/// Every program in `directory`, a build's release directory.
fn runnable(directory: &Path) -> Vec<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            entry.metadata().is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o100 != 0
            })
        })
        .map(|entry| entry.path())
        .collect()
}

/// Every program in `directory`, a build's release directory, by its
/// name: its bytes.
fn programs_in(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    runnable(directory)
        .into_iter()
        .map(|path| {
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let bytes = std::fs::read(&path).unwrap_or_default();
            (name, bytes)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use atomos_output::Output;

    use super::{
        Unanswered, changed_by_t, compared, compiled, copied, dependencies, differences, flagged,
        judged, listed_alike, listing, pinned, projected, ready, remapped, sources, sysroot_laid,
        touched,
    };
    use crate::process::Program;
    use crate::restructure::map::Map;
    use crate::restructure::tests::{WORKSPACE, written};
    use crate::restructure::tree::{Entry, Tree};
    use crate::restructure::{Command, Restructured, Steps, carried_out};

    /// Verifies: REQ-CI-599. Technique: decision table. Oracle:
    /// specification -- a checkout's sysroot is laid before it compiles as
    /// the driver lays it: the check that holds runs no step after it; the
    /// one that fails runs the step, whose failure is said with its
    /// command; a program that cannot start is said as such; and a
    /// workspace that pins nothing lays nothing, while one that pins a
    /// component and cannot build its check fails.
    #[test]
    fn a_sysroot_is_laid_where_its_check_fails_and_its_workspace_pins_one() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let (output, _kept) = Output::kept(false);
        let run =
            |check: &str, step: &str| ready(at, [Program::new(check), Program::new(step)], &output);
        assert!(run("true", "false").is_ok());
        assert!(run("false", "true").is_ok());
        assert!(
            matches!(run("false", "false"), Err(Unanswered::Failed { ref command, .. }) if command.contains("false")),
            "{:?}",
            run("false", "false")
        );
        // A check that fails otherwise than "not its pins" -- its build,
        // say -- lays nothing and is said as itself.
        let otherwise = ready(
            at,
            [
                Program::new("sh").args(["-c", "exit 2"]),
                Program::new("true"),
            ],
            &output,
        );
        assert!(
            matches!(otherwise, Err(Unanswered::Failed { ref command, .. }) if command.contains("exit 2")),
            "{otherwise:?}"
        );
        let absent = at.join("absent").display().to_string();
        assert!(matches!(run(&absent, "true"), Err(Unanswered::Started(_))));
        assert!(matches!(run("false", &absent), Err(Unanswered::Started(_))));
        assert!(sysroot_laid(at, false, &output).is_ok());
        // A workspace whose manifest cargo cannot read: its check, and its
        // laying, fail wherever the test's directory lies.
        written(at, &[("Cargo.toml", "[workspace\n")]);
        assert!(matches!(
            sysroot_laid(at, true, &output),
            Err(Unanswered::Failed { .. })
        ));
    }

    /// Verifies: REQ-CI-599. Technique: partition of where a pin lies.
    /// Oracle: specification -- the sysroot's crate pins its components
    /// in its `data/`, flat before the move and under its place after it;
    /// a tree without a pin there, or with one elsewhere, pins none.
    #[test]
    fn a_tree_pins_a_sysroot_where_its_crate_s_data_holds_a_pin_flat_or_placed() {
        let pins = crate::sysroot::PINS;
        let with = |paths: &[&str]| -> Tree {
            paths
                .iter()
                .map(|path| ((*path).to_owned(), Entry::file("")))
                .collect()
        };
        assert!(pinned(&with(&[&format!("{pins}/openzfs.pin")])));
        assert!(pinned(&with(&[
            "crates/foundation/atomos-sysroot/data/openzfs.pin"
        ])));
        assert!(!pinned(&with(&[&format!("{pins}/README")])));
        assert!(!pinned(&with(&["crates/atomos-sysroot/database/x.pin"])));
        assert!(!pinned(&with(&["crates/atomos-other/data/openzfs.pin"])));
        assert!(!pinned(&with(&["docs/openzfs.pin"])));
    }

    /// Verifies: REQ-CI-599. Technique: scenario. Oracle: relation.
    /// A workspace and its move, built: the same metadata, the same tests
    /// and the same programs.
    #[test]
    fn a_workspace_and_its_move_build_the_same() {
        let (output, _kept) = Output::kept(false);
        let root = tempfile::tempdir().expect("a directory");
        written(root.path(), WORKSPACE);
        let scratch = tempfile::tempdir().expect("a directory");
        let into = scratch.path().join("after");
        let both = Steps {
            structure: true,
            tests: true,
        };
        assert!(
            carried_out(
                &Command::Apply(both, Some(into.clone())),
                root.path(),
                &output
            )
            .expect("written")
        );
        assert!(compared(both, (root.path(), &into), &[], &output));
        // Each check alone.
        for only in atomos_task_grammar::restructure::CHECKS {
            assert!(
                compared(both, (root.path(), &into), &[only], &output),
                "{only}"
            );
        }
        // S alone, compared as S alone made it.
        let structure = Steps {
            structure: true,
            tests: false,
        };
        let alone = scratch.path().join("after-s");
        assert!(
            carried_out(
                &Command::Apply(structure, Some(alone.clone())),
                root.path(),
                &output
            )
            .expect("written")
        );
        assert!(compared(structure, (root.path(), &alone), &[], &output));
    }

    /// Verifies: REQ-CI-599. Technique: fault-injection. Oracle: specification.
    /// A tree the move cannot map, and a checkout Cargo cannot read, fail
    /// the comparison.
    #[test]
    fn what_cannot_be_mapped_or_built_fails_the_comparison() {
        let (output, _kept) = Output::kept(false);
        let undeclared = tempfile::tempdir().expect("a directory");
        written(
            undeclared.path(),
            &[("Cargo.toml", "[workspace]\nmembers = []\n")],
        );
        let both = Steps {
            structure: true,
            tests: true,
        };
        assert!(!compared(
            both,
            (undeclared.path(), undeclared.path()),
            &[],
            &output
        ));
        let root = tempfile::tempdir().expect("a directory");
        written(root.path(), WORKSPACE);
        let nothing = tempfile::tempdir().expect("a directory");
        assert!(!compared(both, (root.path(), nothing.path()), &[], &output));
        // Cargo fails in a checkout whose manifest it cannot read, with no
        // target named, which leaves every test unlisted: said as its
        // failure, not as tests gone.
        let unreadable = tempfile::tempdir().expect("a directory");
        written(unreadable.path(), &[("Cargo.toml", "[workspace\n")]);
        let listed = listing(unreadable.path(), false, &output);
        assert!(
            matches!(
                &listed,
                Err(Unanswered::Failed { command, said })
                    if command.contains("--list") && !said.is_empty()
            ),
            "{listed:?}"
        );
        let missing = tempfile::tempdir().expect("a directory");
        assert!(!compared(
            both,
            (&missing.path().join("gone"), root.path()),
            &[],
            &output
        ));
    }

    /// Verifies: REQ-CI-599. Technique: partition. Oracle: specification.
    /// A program made or lost by a step fails, and so does one whose bytes T
    /// changed though it is built from nothing T changed; one built from
    /// what T changed is said with its files, whether or not its bytes
    /// changed; and a program S changed is said.
    #[test]
    fn programs_made_or_lost_fail_and_programs_changed_are_said() {
        let directories = tempfile::tempdir().expect("a directory");
        let programs = |directory: &str, files: &[(&str, &[u8])]| {
            let path = directories.path().join(directory);
            std::fs::create_dir_all(&path).expect("made");
            for (name, bytes) in files {
                atomos_testkit::executable::write(path.join(name), bytes, 0o755);
            }
            std::fs::write(path.join("listing.d"), "not a program").expect("written");
            path
        };
        let before = programs(
            "before",
            &[
                ("same", b"1"),
                ("changed", b"1"),
                ("reflowed", b"r"),
                ("touched", b"t"),
                ("dropped", b"d"),
                ("lost", b"l"),
            ],
        );
        let split = programs(
            "split",
            &[
                ("same", b"1"),
                ("changed", b"2"),
                ("reflowed", b"R"),
                ("touched", b"t"),
                ("dropped", b"d"),
                ("new", b"n"),
            ],
        );
        let after = programs(
            "after",
            &[
                ("same", b"1"),
                ("changed", b"3"),
                ("reflowed", b"R"),
                ("touched", b"t"),
                ("new", b"n"),
                ("newer", b"m"),
            ],
        );
        let touched = BTreeMap::from([
            ("reflowed".to_owned(), vec!["crates/r/src/a.rs".to_owned()]),
            (
                "touched".to_owned(),
                vec![
                    "crates/t/build.rs".to_owned(),
                    "crates/t/src/b.rs".to_owned(),
                ],
            ),
        ]);
        let (differs, said) = judged([&before, &split, &after], &touched);
        assert_eq!(
            differs,
            [
                "changed differs after T, though it is built from nothing T changed",
                "lost is a program only before the move",
                "dropped is a program only before the move",
                "new is a program only after the move",
                "newer is a program only after the move"
            ]
        );
        assert_eq!(
            said,
            [
                "reflowed is built from what T changed and differs after T: crates/r/src/a.rs",
                "touched is built from what T changed and keeps its bytes after T: crates/t/build.rs, crates/t/src/b.rs",
                "changed differs after S"
            ]
        );
    }

    /// Verifies: REQ-CI-599. Technique: partition. Oracle: specification.
    /// Two listings are alike where their tests, read back, and their
    /// failing targets are the same; a target failing in one alone, or a
    /// test listed once more, is a difference.
    #[test]
    fn listings_are_alike_in_their_tests_and_their_failing_targets() {
        let read_back = |text: &str| text.replace("new", "old");
        let listing = |tests: &str, failing: &[&str]| {
            Ok((
                tests.to_owned(),
                failing
                    .iter()
                    .map(|line| (*line).to_owned())
                    .collect::<Vec<_>>(),
            ))
        };
        assert_eq!(
            listed_alike(
                listing("a: test\n", &[]),
                Err(Unanswered::Failed {
                    command: "cargo test".to_owned(),
                    said: "no".to_owned(),
                }),
                read_back,
            ),
            (vec!["cargo test failed: no".to_owned()], Vec::new())
        );
        assert_eq!(
            listed_alike(
                listing("old::a: test\nb: bench\nnoise\n", &["`-p old --test t`"]),
                listing("new::a: test\nb: bench\n", &["`-p new --test t`"]),
                read_back,
            ),
            (
                Vec::new(),
                vec!["fails before the move: `-p old --test t`".to_owned()]
            )
        );
        let (differs, _) = listed_alike(
            listing("a: test\n", &[]),
            listing(
                "a: test\na: test\n",
                &["`-p x --test t`", "error: could not compile `x` (lib test)"],
            ),
            read_back,
        );
        assert_eq!(
            differs,
            [
                "a: test: 1 before, 2 after",
                "the tests cannot be listed: error: could not compile `x` (lib test)",
                "the targets failing differ:  before, `-p x --test t` error: could not compile `x` (lib test) after"
            ]
        );
    }

    /// Verifies: REQ-CI-599. Technique: partition. Oracle: specification.
    /// Each reason a build's question goes unanswered says what failed.
    #[test]
    fn each_unanswered_question_says_what_failed() {
        let cause = || std::io::Error::other("full");
        let said: Vec<String> = [
            Unanswered::Started(atomos_syscall_process::supervision::Error::Start {
                program: "cargo".to_owned(),
                source: cause(),
            }),
            Unanswered::Failed {
                command: "cargo build".to_owned(),
                said: "error".to_owned(),
            },
            Unanswered::Json(crate::json::Unparsed {
                why: "it is no JSON",
                line: 1,
                column: 2,
            }),
            Unanswered::Written("flags.toml".into(), cause()),
            Unanswered::Alone(crate::restructure::tree::Error::Written(
                "x".into(),
                cause(),
            )),
            Unanswered::Read(crate::restructure::tree::Error::Written(
                "y".into(),
                cause(),
            )),
            Unanswered::Formatted(Box::new(crate::restructure::Error::Failed)),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "cargo could not be run",
                "cargo build failed: error",
                "cargo metadata's answer is not in its form",
                "flags.toml could not be written",
                "a tree to be built in turn could not be written",
                "the tree after T alone could not be read back",
                "the tree after T alone could not be laid out",
            ]
        );
    }

    /// Verifies: REQ-CI-599. Technique: partition. Oracle: specification.
    /// Each build is given its root and every path its steps moved, back
    /// to the one before: the tree before the move and after T alone the
    /// one directory they are built in turn in, a leaf module made a
    /// folder by T, a crate's folder by S, and the leaf through both;
    /// nothing T moved that no program holds.
    #[test]
    fn each_build_is_given_the_paths_it_moved_back() {
        let pairs = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(was, is)| ((*was).to_owned(), (*is).to_owned()))
                .collect()
        };
        let restructured = Restructured {
            before: Tree::new(),
            split: Tree::new(),
            after: Tree::new(),
            tests: Map::new(pairs(&[
                ("crates/a/src/b.rs", "crates/a/src/b/mod.rs"),
                (
                    "crates/a/proptest-regressions/b.txt",
                    "crates/a/proptest-regressions/b/tests.txt",
                ),
            ])),
            structure: Map::new(pairs(&[("crates/a", "crates/x/a")])),
            left: Vec::new(),
            climbs: Vec::new(),
            steps: Steps {
                structure: true,
                tests: true,
            },
        };
        let [before, split, after] = remapped(&restructured, [Path::new("/t"), Path::new("/m")]);
        assert_eq!(before, ["--remap-path-prefix=/t=/atomos"]);
        assert_eq!(
            split,
            [
                "--remap-path-prefix=/t=/atomos",
                "--remap-path-prefix=crates/a/src/b/mod.rs=crates/a/src/b.rs"
            ]
        );
        assert_eq!(
            after,
            [
                "--remap-path-prefix=/m=/atomos",
                "--remap-path-prefix=crates/x/a=crates/a",
                "--remap-path-prefix=crates/x/a/src/b/mod.rs=crates/a/src/b.rs"
            ]
        );
    }

    /// Verifies: REQ-CI-599. Technique: partition. Oracle: specification.
    /// What a program is built from is read from Cargo's list beside it:
    /// the checkout's files alone, a space in a name escaped, a program
    /// without its list built from nothing.
    #[test]
    fn what_each_program_is_built_from_is_read_from_cargo_s_list() {
        assert_eq!(
            dependencies(
                "/c/target/release/p: /c/crates/a/src/lib.rs /c/crates/a/my\\ file.rs /usr/lib/x.rs\n\n/c/crates/a/src/lib.rs:\n",
                "/c/"
            ),
            BTreeSet::from([
                "crates/a/src/lib.rs".to_owned(),
                "crates/a/my file.rs".to_owned()
            ])
        );
        let directories = tempfile::tempdir().expect("a directory");
        let release = directories.path().join("release");
        std::fs::create_dir_all(&release).expect("made");
        atomos_testkit::executable::write(release.join("listed"), b"p", 0o755);
        atomos_testkit::executable::write(release.join("unlisted"), b"p", 0o755);
        std::fs::write(
            release.join("listed.d"),
            format!("x: {}/crates/a/build.rs\n", directories.path().display()),
        )
        .expect("written");
        assert_eq!(
            sources(&release, directories.path()),
            BTreeMap::from([
                (
                    "listed".to_owned(),
                    BTreeSet::from(["crates/a/build.rs".to_owned()])
                ),
                ("unlisted".to_owned(), BTreeSet::new()),
            ])
        );
    }

    /// Verifies: REQ-CI-599. Technique: partition. Oracle: specification.
    /// The files T changed are those whose product part it changed,
    /// wherever its map puts them: a test module moved out is no change,
    /// nor is a comment's link; a path rewritten in the code or in a string
    /// is, and so is any other file changed. A program is built from what T
    /// changed where its list names such a file or a directory above one.
    #[test]
    fn what_t_changed_is_found_in_what_each_program_is_built_from() {
        let module = "fn a() {}\n\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n";
        let declared = "fn a() {}\n\n#[cfg(test)]\nmod tests;\n";
        let tree = |files: &[(&str, &str)]| -> Tree {
            files
                .iter()
                .map(|(path, text)| ((*path).to_owned(), Entry::file(*text)))
                .collect()
        };
        let before = tree(&[
            ("crates/a/src/b.rs", module),
            (
                "crates/a/src/c.rs",
                "const P: &str = \"crates/a/src/b.rs\";\n",
            ),
            (
                "crates/a/src/d.rs",
                "//! [x](../x.md)\nfn d() {}\nconst S: &str = \"a\n// ../z\";\n",
            ),
            ("crates/a/data/x", "x"),
            ("crates/a/src/gone.rs", "fn g() {}\n"),
        ]);
        let split = tree(&[
            ("crates/a/src/b/mod.rs", declared),
            ("crates/a/src/b/tests.rs", "fn t() {}\n"),
            (
                "crates/a/src/c.rs",
                "const P: &str = \"crates/a/src/b/mod.rs\";\n",
            ),
            (
                "crates/a/src/d.rs",
                "//! [x](../../x.md)\nfn d() {}\nconst S: &str = \"a\n// ../../z\";\n",
            ),
            ("crates/a/data/x", "y"),
        ]);
        let tests = Map::new(BTreeMap::from([(
            "crates/a/src/b.rs".to_owned(),
            "crates/a/src/b/mod.rs".to_owned(),
        )]));
        let changed = changed_by_t(&before, &split, &tests);
        assert_eq!(
            changed,
            BTreeSet::from([
                "crates/a/data/x".to_owned(),
                "crates/a/src/c.rs".to_owned(),
                "crates/a/src/d.rs".to_owned(),
                "crates/a/src/gone.rs".to_owned(),
            ])
        );
        assert_eq!(
            compiled("//! [x](../x.md)\n/* a\n[y](../y.md) */\nfn d() {}\n"),
            compiled("//! [x](../../x.md)\n/* a\n[y](../../y.md) */\nfn d() {}\n")
        );
        let built_from = BTreeMap::from([
            (
                "p".to_owned(),
                BTreeSet::from(["crates/a/src/b.rs".to_owned()]),
            ),
            (
                "q".to_owned(),
                BTreeSet::from(["crates/a/data/".to_owned()]),
            ),
            (
                "r".to_owned(),
                BTreeSet::from(["crates/a/src/c.rs".to_owned()]),
            ),
        ]);
        assert_eq!(
            touched(built_from, &changed),
            BTreeMap::from([
                ("q".to_owned(), vec!["crates/a/data/x".to_owned()]),
                ("r".to_owned(), vec!["crates/a/src/c.rs".to_owned()]),
            ])
        );
    }

    /// Verifies: REQ-CI-599. Technique: fault-injection. Oracle: specification.
    /// A build's programs are kept aside before the next build in the same
    /// directory replaces them: what an earlier comparison kept goes, a file
    /// that is no program is not kept, and a place that cannot be emptied
    /// stops the comparison, naming it.
    #[test]
    fn a_build_s_programs_are_kept_before_the_next_replaces_them() {
        let directories = tempfile::tempdir().expect("a directory");
        let release = directories.path().join("release");
        std::fs::create_dir_all(&release).expect("made");
        atomos_testkit::executable::write(release.join("program"), b"p", 0o755);
        std::fs::write(release.join("program.d"), "not a program").expect("written");
        let kept = directories.path().join("kept");
        copied(&release, &kept).expect("kept");
        std::fs::write(kept.join("earlier"), "kept by an earlier comparison").expect("written");
        copied(&release, &kept).expect("kept again");
        let mut names: Vec<String> = std::fs::read_dir(&kept)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names, ["program"]);
        assert_eq!(std::fs::read(kept.join("program")).expect("read"), b"p");
        assert!(matches!(
            copied(&release, Path::new("/dev/null/kept")),
            Err(Unanswered::Written(path, _)) if path == Path::new("/dev/null/kept")
        ));
    }

    /// Verifies: REQ-CI-599. Technique: fault-injection. Oracle: specification.
    /// Flags that cannot be written where the build would read them stop
    /// the comparison, naming the file; written, they are an argument file
    /// of rustc's named by a configuration of Cargo's.
    #[test]
    fn the_flags_are_an_argument_file_named_by_a_configuration() {
        assert!(matches!(
            flagged(Path::new("/dev/null"), &[]),
            Err(Unanswered::Written(..))
        ));
        let checkout = tempfile::tempdir().expect("a directory");
        let configuration =
            flagged(checkout.path(), &["-a".to_owned(), "-b".to_owned()]).expect("written");
        let arguments = checkout.path().join("target/restructure-flags.txt");
        assert_eq!(
            std::fs::read_to_string(&configuration).expect("read"),
            format!(
                "[target.'cfg(all())']\nrustflags = [\"@{}\"]\n",
                arguments.display()
            )
        );
        assert_eq!(
            std::fs::read_to_string(&arguments).expect("read"),
            "-a\n-b\n"
        );
    }

    /// Verifies: REQ-CI-599. Technique: partition. Oracle: specification.
    /// Metadata that is no JSON is refused; two projections differ by
    /// what one has, the other lacks, and what both hold apart.
    #[test]
    fn projections_are_read_and_compared() {
        assert!(matches!(
            projected("no json", "/"),
            Err(Unanswered::Json(fault)) if fault.why == "it is no JSON"
        ));
        // A package without the ID Cargo always says is not its answer.
        assert!(matches!(
            projected(
                r#"{"packages": [{"name": "a"}], "workspace_members": [], "resolve": {"nodes": []}}"#,
                "/"
            ),
            Err(Unanswered::Json(_))
        ));
        let said = r#"{
            "packages": [
                {"id": "a 1", "name": "a", "version": "1.0.0", "source": "registry+x",
                 "manifest_path": "/h/a/Cargo.toml"},
                {"id": "m 0", "name": "m", "version": "0.1.0", "source": null,
                 "manifest_path": "/r/crates/m/Cargo.toml",
                 "features": {"f": ["a/g"]},
                 "targets": [
                     {"name": "m", "kind": ["lib"], "src_path": "/r/crates/m/src/lib.rs"},
                     {"name": "t", "kind": ["test"], "src_path": "/r/crates/m/tests/t.rs",
                      "required-features": ["f"]}
                 ],
                 "dependencies": [
                     {"name": "a", "req": "^1", "kind": null, "optional": true,
                      "features": ["g"], "target": "cfg(unix)"},
                     {"name": "a", "req": "^1", "kind": "dev", "optional": false,
                      "features": [], "target": null}
                 ]}
            ],
            "workspace_members": ["m 0"],
            "resolve": {"nodes": []}
        }"#;
        assert_eq!(
            projected(said, "/r").expect("read"),
            BTreeMap::from([
                ("a 1.0.0".to_owned(), "1.0.0 registry+x".to_owned()),
                (
                    "m 0.1.0".to_owned(),
                    "0.1.0 crates/m features {\"f\": [\"a/g\"]} \
                     targets [\"[\\\"lib\\\"] m src/lib.rs []\", \
                     \"[\\\"test\\\"] t tests/t.rs [\\\"f\\\"]\"] \
                     dependencies [\"a ^1 None true [\\\"g\\\"] Some(\\\"cfg(unix)\\\")\", \
                     \"a ^1 Some(\\\"dev\\\") false [] None\"]"
                        .to_owned()
                ),
            ])
        );
        let was = BTreeMap::from([
            ("same".to_owned(), "1".to_owned()),
            ("apart".to_owned(), "1".to_owned()),
            ("gone".to_owned(), "1".to_owned()),
        ]);
        let is = BTreeMap::from([
            ("same".to_owned(), "1".to_owned()),
            ("apart".to_owned(), "2".to_owned()),
            ("new".to_owned(), "1".to_owned()),
        ]);
        assert_eq!(
            differences(&was, &is),
            ["apart: 1 before, 2 after", "gone is gone", "new is new"]
        );
    }
}
