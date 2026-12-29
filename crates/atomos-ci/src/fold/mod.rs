// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask fold`: the tools a batch of blocks is folded with, each a
//! cherry-pick onto the batch's stack (decision 0252).
//!
//! - `fold rows <path>...` -- an index whose rows both sides changed,
//!   merged row by row ([`rows`]);
//! - `fold locks <path>...` -- a Cargo lock, merged package by package
//!   ([`locks`]);
//! - `fold numbers <path>...` -- a file of counts, merged number by number
//!   ([`numbers`]);
//! - `fold derived <path>...` -- a derived file, kept as ours had it and
//!   derived again once the tree is put together (`cargo xtask derive`);
//! - `fold check --onto <stack> <commit>` -- the stack with a block's
//!   commit picked onto it, checked before it goes on ([`check`]);
//! - `fold check --base <base> <pin> [--twin <commit>=<twin>]...` -- a
//!   pin's translations held to its base's, the fold's last step before a
//!   train's generated files are made anew ([`translations`]), and each
//!   commit of the pin named with its twin judged as that twin's pick
//!   ([`authored`]);
//! - `fold rows|locks|numbers|derived --driver <base> <ours> <theirs>
//!   <path>` -- the same merge as Git's merge driver runs it, at every
//!   merge, cherry-pick and rebase ([`driver`]).
//!
//! The merges are one way: three-way, from the base, ours and theirs, each
//! read whole -- from Git's index, the stages 1, 2 and 3 a conflicted path
//! holds while a pick stops, or from the files Git hands its driver --
//! never from the conflict's hunks, which are only what Git could not
//! place, and say nothing of a row Git placed wrongly beside them. A path
//! whose two sides cannot both be read -- one side deleted it, or nothing
//! is in conflict there -- is refused. A merge that resolves everything
//! writes the file and stages it; one that leaves a conflict writes it with
//! Git's markers around each place, names why, and leaves it unstaged.
//!
//! `.gitattributes` names how each path is merged (`merge=atomos-rows`, and
//! so on), and the fold reads it: a path is merged only as the table says,
//! and only in a clone whose configuration defines the four drivers as the
//! fold's, which `cargo xtask setup` writes -- where it does not, Git would
//! have merged the path as text without a word.

pub mod authored;
pub mod cell;
pub mod check;
pub mod driver;
pub mod locks;
pub mod merge;
pub mod numbers;
pub mod rows;
pub mod translations;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_output::{Outcome, Output};

use crate::repository;
use merge::{Lines, Piece};

/// How a file is merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Merge {
    /// Row by row ([`rows`]).
    Rows,
    /// Package by package ([`locks`]).
    Locks,
    /// Number by number ([`numbers`]).
    Numbers,
    /// Not at all: a derived file, kept as ours had it, derived again once
    /// the tree is put together.
    Derived,
}

impl Merge {
    /// The word the command line writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Rows => "rows",
            Self::Locks => "locks",
            Self::Numbers => "numbers",
            Self::Derived => "derived",
        }
    }
}

/// A tree a pick or a pin is judged against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The block's base, or a pin's.
    Base,
    /// The stack before the pick.
    Ours,
    /// The block's commit.
    Theirs,
}

impl Side {
    /// Its name, as the fold's messages say it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Base => "the base",
            Self::Ours => "ours",
            Self::Theirs => "theirs",
        }
    }
}

/// A commit of a pin and the commit it was picked as: its twin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Twin {
    /// The pin's commit, as named.
    pub commit: String,
    /// Its twin, as named.
    pub twin: String,
}

/// A command line of `fold`, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Merge these paths so.
    Merge(Merge, Vec<String>),
    /// Merge so as Git's driver: the files Git hands it.
    Drive(Merge, driver::Arguments),
    /// Check the index: `commit` picked onto `onto`.
    Check {
        /// The stack before the pick.
        onto: String,
        /// The block's commit, as it was made.
        commit: String,
    },
    /// Check a pin's translations against its base's, and each of its
    /// commits a twin is named for as that twin's pick.
    CheckPin {
        /// The commit the pin is held to.
        base: String,
        /// The pin.
        pin: String,
        /// Each commit named with its twin, in the order named.
        twins: Vec<Twin>,
    },
}

/// What is wrong with a command line of `fold`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// No tool named.
    #[error("fold names no tool: rows, locks, numbers, derived or check")]
    Untooled,
    /// A tool no one knows.
    #[error("fold has no tool {0}: rows, locks, numbers, derived or check")]
    Unknown(String),
    /// A driver's command line without Git's four arguments.
    #[error("fold {0} --driver takes Git's four: the base's file, ours's, theirs' and the path")]
    Undriven(&'static str),
    /// A merge given no path.
    #[error("fold {0} names no path to merge")]
    Unpathed(&'static str),
    /// A check without what it checks.
    #[error(
        "fold check takes --onto <stack> and the block's commit, or --base <base> and a pin, with --twin <commit>=<twin> for each commit of the pin to judge as its twin's pick"
    )]
    Unchecked,
    /// A twin named without its commit, or a commit without its twin.
    #[error("fold check --twin takes <commit>=<twin>, not {0}")]
    Untwinned(String),
}

/// A command line of `fold`, read: `rows|locks|numbers|derived <path>...`,
/// the same with `--driver` and Git's four arguments, `check --onto
/// <stack> <commit>` or `check --base <base> <pin> [--twin
/// <commit>=<twin>]...`.
///
/// # Errors
///
/// What is wrong with it.
pub fn read_command(arguments: &[String]) -> Result<Command, Misused> {
    let Some((tool, rest)) = arguments.split_first() else {
        return Err(Misused::Untooled);
    };
    let merge = match tool.as_str() {
        "rows" => Merge::Rows,
        "locks" => Merge::Locks,
        "numbers" => Merge::Numbers,
        "derived" => Merge::Derived,
        "check" => return checked(rest),
        other => return Err(Misused::Unknown(other.to_owned())),
    };
    match rest {
        [] => Err(Misused::Unpathed(merge.word())),
        [flag, rest @ ..] if flag == driver::DRIVER => match rest {
            [base, ours, theirs, path] => Ok(Command::Drive(
                merge,
                driver::Arguments {
                    base: base.clone(),
                    ours: ours.clone(),
                    theirs: theirs.clone(),
                    path: path.clone(),
                },
            )),
            _ => Err(Misused::Undriven(merge.word())),
        },
        paths => Ok(Command::Merge(merge, paths.to_vec())),
    }
}

/// The arguments of `fold check`, read: `--onto <stack>` and the block's
/// commit, or `--base <base>`, a pin and `--twin <commit>=<twin>` for each
/// commit of the pin to judge as its twin's pick, in any order.
///
/// # Errors
///
/// What is wrong with them.
fn checked(arguments: &[String]) -> Result<Command, Misused> {
    let (mut onto, mut base) = (None, None);
    let (mut twins, mut named) = (Vec::new(), Vec::new());
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        match argument.as_str() {
            flag @ ("--onto" | "--base" | "--twin") => {
                let value = rest.next().ok_or(Misused::Unchecked)?.clone();
                let held = match flag {
                    "--onto" => onto.replace(value).is_some(),
                    "--base" => base.replace(value).is_some(),
                    _ => {
                        let twin = value
                            .split_once('=')
                            .filter(|(commit, twin)| !commit.is_empty() && !twin.is_empty())
                            .map(|(commit, twin)| Twin {
                                commit: commit.to_owned(),
                                twin: twin.to_owned(),
                            })
                            .ok_or_else(|| Misused::Untwinned(value.clone()))?;
                        twins.push(twin);
                        false
                    }
                };
                if held {
                    return Err(Misused::Unchecked);
                }
            }
            flag if flag.starts_with("--") => return Err(Misused::Unchecked),
            name => named.push(name.to_owned()),
        }
    }
    match (onto, base, named.as_slice()) {
        (Some(onto), None, [commit]) if twins.is_empty() => Ok(Command::Check {
            onto,
            commit: commit.clone(),
        }),
        (None, Some(base), [pin]) => Ok(Command::CheckPin {
            base,
            pin: pin.clone(),
            twins,
        }),
        _ => Err(Misused::Unchecked),
    }
}

/// Why a fold could not be made or checked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Git could not be asked, or refused.
    #[error(transparent)]
    Repository(#[from] repository::Error),
    /// The path holds no conflict, or one side's version is not there.
    #[error(
        "{path}: both sides cannot be read from the index ({held}): a fold merges a path a pick left in conflict, changed on both sides"
    )]
    Sideless {
        /// The path.
        path: String,
        /// Which stages the index holds of it.
        held: String,
    },
    /// A version Git handed a driver could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A path the table names another merge for, or none.
    #[error(
        "{path}: .gitattributes names {}, not merge={}: a path is merged as the table says",
        .named.as_deref().map_or_else(|| "no merge of the fold's".to_owned(), |named| format!("merge={named}")),
        .merge.driver()
    )]
    Unattributed {
        /// The path.
        path: String,
        /// The driver the table names for it, where it names one.
        named: Option<String>,
        /// The merge asked.
        merge: Merge,
    },
    /// A version that is no text.
    #[error("{path}: {side}'s version is not UTF-8")]
    Unreadable {
        /// The path.
        path: String,
        /// Whose.
        side: &'static str,
    },
    /// A version of a lock that is none.
    #[error("{path}: {side}'s version is no lock")]
    Unlocked {
        /// The path.
        path: String,
        /// Whose.
        side: &'static str,
        /// Why.
        #[source]
        source: locks::Error,
    },
    /// The work tree is not the index, which the check reads.
    #[error(
        "the work tree is not the index: {paths}; stage or remove each, so that the compile sees the tree the checks read"
    )]
    Unsettled {
        /// Each path, as `git status` says it.
        paths: String,
    },
    /// A twin named for a commit the pin does not hold after its base, or
    /// for a commit named with another twin already.
    #[error("--twin {named}: {why}")]
    Unpaired {
        /// The pair, as named.
        named: String,
        /// Why it pairs nothing.
        why: &'static str,
    },
    /// A commit that is no pick's: a merge, or a root.
    #[error("{commit} has {parents} parent(s): a pick's commit has one, its base")]
    Unpicked {
        /// The commit, as named.
        commit: String,
        /// How many parents it has.
        parents: usize,
    },
    /// The merged file could not be written.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A merged lock Cargo refuses.
    #[error("cargo metadata --locked refuses the merged {path}, written and not staged: {said}")]
    Refused {
        /// The lock's path.
        path: String,
        /// What Cargo said.
        said: String,
    },
}

/// The three versions, as a person names them.
const SIDES: [&str; 3] = ["the base", "ours", "theirs"];

/// What a merge of one path came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    /// Why each place is still in conflict; none where the file is staged.
    pub conflicts: Vec<String>,
    /// What the merge decided that a person is to read: each line merged
    /// by arithmetic.
    pub notes: Vec<String>,
}

/// The three versions of a conflicted `path` the index holds: the base,
/// empty where both sides added the path, ours and theirs.
///
/// # Errors
///
/// Git could not be asked; ours or theirs is not there.
pub fn sides(root: &Path, path: &str) -> Result<[Vec<u8>; 3], Error> {
    // A path is a file's name, never a pattern of Git's: `docs/*.md`
    // would gather the stages of every file it matches.
    let listed = repository::asked(
        root,
        &[
            "--literal-pathspecs",
            "ls-files",
            "--unmerged",
            "-z",
            "--",
            path,
        ],
        None,
    )?;
    let mut objects: [Option<String>; 3] = [None, None, None];
    for entry in listed
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let text = String::from_utf8_lossy(entry);
        let fields: Vec<&str> = text
            .split_once('\t')
            .filter(|(_, named)| *named == path)
            .map_or_else(Vec::new, |(head, _)| head.split(' ').collect());
        if let [_, object, stage] = fields.as_slice()
            && let Some(slot) = stage
                .parse::<usize>()
                .ok()
                .and_then(|stage| stage.checked_sub(1))
                .and_then(|at| objects.get_mut(at))
        {
            *slot = Some((*object).to_owned());
        }
    }
    let [base, Some(ours), Some(theirs)] = objects.clone() else {
        let held: Vec<&str> = ["base", "ours", "theirs"]
            .iter()
            .zip(&objects)
            .filter(|(_, object)| object.is_some())
            .map(|(side, _)| *side)
            .collect();
        return Err(Error::Sideless {
            path: path.to_owned(),
            held: if held.is_empty() {
                "no stage".to_owned()
            } else {
                held.join(", ")
            },
        });
    };
    let asked: Vec<String> = base.iter().cloned().chain([ours, theirs]).collect();
    let mut read = repository::objects(root, &asked)?.into_iter();
    let base = if base.is_some() {
        read.next().unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok([
        base,
        read.next().unwrap_or_default(),
        read.next().unwrap_or_default(),
    ])
}

/// The merge of three versions of `path` as `merge` merges them: the file's
/// new text, and what came of it.
///
/// # Errors
///
/// A version that is no text, or no lock where a lock is merged.
pub fn merged(
    merge: Merge,
    path: &str,
    versions: &[Vec<u8>; 3],
) -> Result<(String, Merged), Error> {
    let mut texts: [&str; 3] = [""; 3];
    for ((text, version), side) in texts.iter_mut().zip(versions).zip(SIDES) {
        *text = std::str::from_utf8(version).map_err(|_| Error::Unreadable {
            path: path.to_owned(),
            side,
        })?;
    }
    let lines = texts.map(Lines::of);
    let [base, ours, theirs] = [&lines[0].lines, &lines[1].lines, &lines[2].lines];
    let pieces = match merge {
        Merge::Locks => return lock_merged(path, texts),
        // A derived file is no merge's: ours's version stands until the
        // tree it is derived from is whole.
        Merge::Derived => {
            return Ok((
                texts[1].to_owned(),
                Merged {
                    conflicts: Vec::new(),
                    notes: vec![
                        "kept as ours, a derived file: `cargo xtask derive` derives it once the \
                         tree is put together"
                            .to_owned(),
                    ],
                },
            ));
        }
        Merge::Rows => {
            let kind = rows::Kind::of(path);
            let [b, o, t] = rows::elements(kind, [base, ours, theirs]);
            let pieces = merge::merged(&b, &o, &t, &rows::Rows { kind });
            rows::twice_placed(kind, [base, ours, theirs], pieces)
        }
        Merge::Numbers => {
            let [b, o, t] = numbers::elements([base, ours, theirs]);
            merge::merged(&b, &o, &t, &numbers::Numbers)
        }
    };
    let notes = if merge == Merge::Numbers {
        counted(&pieces, ours, theirs)
    } else {
        Vec::new()
    };
    let conflicts = merge::conflicts(&pieces)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let terminated = lines[1].terminated || lines[2].terminated;
    Ok((
        merge::written(&pieces, terminated),
        Merged { conflicts, notes },
    ))
}

/// The merge of three versions of the lock at `path`: its text, or ours's
/// as it was and every conflict -- nothing is written of a lock that does
/// not merge, which Cargo makes again from the manifests the fold settled.
fn lock_merged(path: &str, texts: [&str; 3]) -> Result<(String, Merged), Error> {
    let mut read = Vec::with_capacity(3);
    for (text, side) in texts.iter().zip(SIDES) {
        // A base without the file -- both sides added it -- pins nothing:
        // the empty lock, where the reader of one refuses a text of no form.
        if side == SIDES[0] && text.is_empty() {
            read.push(locks::Lock {
                head: String::new(),
                packages: std::collections::BTreeMap::new(),
            });
            continue;
        }
        read.push(locks::read(text).map_err(|source| Error::Unlocked {
            path: path.to_owned(),
            side,
            source,
        })?);
    }
    let [base, ours, theirs] = [&read[0], &read[1], &read[2]];
    Ok(match locks::merged(base, ours, theirs) {
        Ok(lock) => (
            locks::written(&lock),
            Merged {
                conflicts: Vec::new(),
                notes: Vec::new(),
            },
        ),
        Err(conflicts) => (
            texts[1].to_owned(),
            Merged {
                conflicts,
                notes: Vec::new(),
            },
        ),
    })
}

/// Each line of `pieces` neither side wrote: made by arithmetic.
fn counted(pieces: &[Piece], ours: &[String], theirs: &[String]) -> Vec<String> {
    pieces
        .iter()
        .filter_map(|piece| match piece {
            Piece::Taken(texts) => Some(texts),
            Piece::Conflict(_) => None,
        })
        .flatten()
        .filter(|line| !ours.contains(line) && !theirs.contains(line))
        .map(|line| format!("counted: {line}"))
        .collect()
}

/// `path`, conflicted in the repository at `root`, merged as `merge` merges
/// it: written, and staged where nothing is left in conflict.
///
/// # Errors
///
/// Its sides cannot be read or merged, or the file written or staged.
pub fn resolve(root: &Path, merge: Merge, path: &str) -> Result<Merged, Error> {
    let versions = sides(root, path)?;
    let (text, merged) = merged(merge, path, &versions)?;
    if merge == Merge::Locks && !merged.conflicts.is_empty() {
        return Ok(merged);
    }
    let file = root.join(path);
    std::fs::write(&file, text).map_err(|source| Error::Unwritten { path: file, source })?;
    if merge == Merge::Locks {
        // A lock merged is proven as Cargo reads it: a package's block
        // that lost what the workspace needs is refused here, not by the
        // gate.
        let refused = check::unlocked(root, &Path::new(path).with_file_name("Cargo.toml"));
        if !refused.is_empty() {
            return Err(Error::Refused {
                path: path.to_owned(),
                said: refused.join("; "),
            });
        }
    }
    if merged.conflicts.is_empty() {
        repository::asked(root, &["--literal-pathspecs", "add", "--", path], None)?;
    }
    Ok(merged)
}

/// `cargo xtask fold ...`.
pub fn task(arguments: &[String], output: &Output) -> ExitCode {
    let command = match read_command(arguments) {
        Ok(command) => command,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let held = match command {
        // Git's driver: the files Git handed it, wherever Git runs it.
        Command::Drive(merge, arguments) => driver::run(merge, &arguments, output),
        Command::Merge(merge, paths) => match configured(output) {
            Ok(root) => match attributed_as(&root, merge, &paths) {
                Ok(()) => resolved(&root, merge, &paths, output),
                Err(refused) => {
                    for error in refused {
                        output.error(&atomos_error::said(&error));
                    }
                    false
                }
            },
            Err(error) => refuse(output, &error),
        },
        Command::Check { onto, commit } => {
            match configured(output).and_then(|root| check::check(&root, &onto, &commit, output)) {
                Ok(findings) => findings == 0,
                Err(error) => refuse(output, &error),
            }
        }
        // Commits alone are read, the table of merges the pin's own: no
        // merge of the fold's runs, nor the work tree.
        Command::CheckPin { base, pin, twins } => {
            let here = std::env::current_dir().unwrap_or_default();
            match repository::root(&here)
                .map_err(Error::from)
                .and_then(|root| check::check_pin(&root, &base, &pin, &twins, output))
            {
                Ok(findings) => findings == 0,
                Err(error) => refuse(output, &error),
            }
        }
    };
    if held {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The root of the repository the task runs in; where its configuration
/// lacks one of the fold's drivers, that said on `output` in one line. A
/// clone is set up for the drivers only where Cargo builds -- a build
/// machine's checkout, a fold on one -- and elsewhere, the workstation's,
/// Git merges the files the table names as text, a derived file among
/// them, and the index form merges what Git left in conflict (the
/// coordinator's ruling of 2026-12-28).
///
/// # Errors
///
/// No repository, or Git could not be asked.
fn configured(output: &Output) -> Result<PathBuf, Error> {
    let here = std::env::current_dir().unwrap_or_default();
    let root = repository::root(&here)?;
    let lacking = driver::unconfigured(&root)?;
    if !lacking.is_empty() {
        output.note(&format!(
            "this clone's configuration lacks the fold's merge drivers ({}): Git merges the \
             files .gitattributes names as text, a derived file among them; `cargo xtask \
             setup` writes them where Cargo builds",
            lacking.join("; ")
        ));
    }
    Ok(root)
}

/// `error` said, and the task failed.
fn refuse(output: &Output, error: &Error) -> bool {
    output.error(&atomos_error::said(error));
    false
}

/// Whether `.gitattributes` of the repository at `root` names `merge` for
/// each of `paths`: each path it names another merge for, or none, refused.
///
/// # Errors
///
/// Each path refused, or Git that could not be asked.
fn attributed_as(root: &Path, merge: Merge, paths: &[String]) -> Result<(), Vec<Error>> {
    let named = driver::attributed(root, None, paths).map_err(|error| vec![error])?;
    let refused: Vec<Error> = paths
        .iter()
        .enumerate()
        .filter_map(|(at, path)| {
            let named = named.get(at).cloned().flatten();
            (named.as_deref() != Some(merge.driver())).then(|| Error::Unattributed {
                path: path.clone(),
                named,
                merge,
            })
        })
        .collect();
    if refused.is_empty() {
        Ok(())
    } else {
        Err(refused)
    }
}

/// Each of `paths` merged and said: whether every one is resolved.
fn resolved(root: &Path, merge: Merge, paths: &[String], output: &Output) -> bool {
    let mut held = true;
    for path in paths {
        match resolve(root, merge, path) {
            Ok(merged) => {
                for note in &merged.notes {
                    output.note(&format!("{path}: {note}"));
                }
                if merged.conflicts.is_empty() {
                    output.outcome(Outcome::Held, path, "merged and staged");
                } else {
                    held = false;
                    let left = if merge == Merge::Locks {
                        "left as it was: make it again with cargo once the manifests are settled"
                    } else {
                        "written with Git's markers at each, and not staged"
                    };
                    output.outcome(
                        Outcome::Failed,
                        path,
                        &format!("{} conflict(s), {left}", merged.conflicts.len()),
                    );
                    for conflict in &merged.conflicts {
                        output.relayed(format!("        {conflict}"));
                    }
                }
            }
            Err(error) => {
                held = false;
                output.outcome(Outcome::Failed, path, &atomos_error::said(&error));
            }
        }
    }
    held
}

#[cfg(test)]
mod tests {
    use super::{Command, Merge, Misused, Twin, counted, merged, read_command};
    use crate::fold::merge::Piece;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn the_command_line_names_a_tool_and_what_it_works_on() {
        assert_eq!(
            read_command(&words("rows docs/QUESTIONS.md ci/a.tsv")),
            Ok(Command::Merge(
                Merge::Rows,
                vec!["docs/QUESTIONS.md".to_owned(), "ci/a.tsv".to_owned()]
            ))
        );
        assert_eq!(
            read_command(&words("locks Cargo.lock")),
            Ok(Command::Merge(Merge::Locks, vec!["Cargo.lock".to_owned()]))
        );
        assert_eq!(
            read_command(&words("numbers a")),
            Ok(Command::Merge(Merge::Numbers, vec!["a".to_owned()]))
        );
        let check = Ok(Command::Check {
            onto: "HEAD~1".to_owned(),
            commit: "abc".to_owned(),
        });
        assert_eq!(read_command(&words("check --onto HEAD~1 abc")), check);
        assert_eq!(read_command(&words("check abc --onto HEAD~1")), check);
        assert_eq!(read_command(&[]), Err(Misused::Untooled));
        assert_eq!(
            read_command(&words("glue a")),
            Err(Misused::Unknown("glue".to_owned()))
        );
        assert_eq!(read_command(&words("rows")), Err(Misused::Unpathed("rows")));
        assert_eq!(
            read_command(&words("locks")),
            Err(Misused::Unpathed("locks"))
        );
        assert_eq!(Merge::Numbers.word(), "numbers");
        assert_eq!(
            read_command(&words("derived a")),
            Ok(Command::Merge(Merge::Derived, vec!["a".to_owned()]))
        );
        assert_eq!(
            read_command(&words(
                "rows --driver .merge_file_1 .merge_file_2 .merge_file_3 a b.md"
            )),
            Err(Misused::Undriven("rows"))
        );
        assert_eq!(
            read_command(&words("locks --driver o a b")),
            Err(Misused::Undriven("locks"))
        );
        assert_eq!(
            read_command(&words("numbers --driver o a b docs/cli.md")),
            Ok(Command::Drive(
                Merge::Numbers,
                super::driver::Arguments {
                    base: "o".to_owned(),
                    ours: "a".to_owned(),
                    theirs: "b".to_owned(),
                    path: "docs/cli.md".to_owned(),
                }
            ))
        );
    }

    /// Verifies: REQ-CI-6184. Technique: syntax -- a pin with and without
    /// twins, a twin's halves, and flags given twice, without their value
    /// or unknown. Oracle: specification (`check --base <base> <pin>
    /// [--twin <commit>=<twin>]...`, in any order).
    #[test]
    fn a_pin_is_checked_with_each_twin_named() {
        let pin = Ok(Command::CheckPin {
            base: "develop".to_owned(),
            pin: "refs/qa/d".to_owned(),
            twins: Vec::new(),
        });
        assert_eq!(read_command(&words("check --base develop refs/qa/d")), pin);
        assert_eq!(read_command(&words("check refs/qa/d --base develop")), pin);
        assert_eq!(
            read_command(&words("check --base develop")),
            Err(Misused::Unchecked)
        );
        assert_eq!(read_command(&words("check abc")), Err(Misused::Unchecked));
        assert_eq!(
            read_command(&words("check --onto a b c")),
            Err(Misused::Unchecked)
        );
        // Twins, each a commit of the pin and the commit it was picked as,
        // in the order named, wherever they stand.
        let twin = |commit: &str, twin: &str| Twin {
            commit: commit.to_owned(),
            twin: twin.to_owned(),
        };
        assert_eq!(
            read_command(&words(
                "check --twin a1=b1 --base develop refs/qa/d --twin HEAD~2=feat/x~1"
            )),
            Ok(Command::CheckPin {
                base: "develop".to_owned(),
                pin: "refs/qa/d".to_owned(),
                twins: vec![twin("a1", "b1"), twin("HEAD~2", "feat/x~1")],
            })
        );
        for half in ["a1", "a1=", "=b1"] {
            assert_eq!(
                read_command(&words(&format!("check --base d p --twin {half}"))),
                Err(Misused::Untwinned(half.to_owned()))
            );
        }
        // A pick has no twins; a flag twice, one without its value and one
        // no one knows are refused.
        for misused in [
            "check --onto HEAD~1 abc --twin a=b",
            "check --base a --base b p",
            "check --onto a --onto b c",
            "check --base d p --twin",
            "check --base d p --all",
            "check --onto s --base d p",
        ] {
            assert_eq!(read_command(&words(misused)), Err(Misused::Unchecked));
        }
    }

    /// Verifies: a derived file is kept as ours had it, and said.
    /// Technique: example. Oracle: specification (derived where the tree
    /// is put together, never merged).
    #[test]
    fn a_derived_file_is_kept_as_ours_and_said() {
        let (text, merged) = merged(
            Merge::Derived,
            "data/derived.tsv",
            &[b"a\n".to_vec(), b"b\n".to_vec(), b"c\n".to_vec()],
        )
        .expect("kept");
        assert_eq!(text, "b\n");
        assert_eq!(merged.conflicts, Vec::<String>::new());
        assert_eq!(merged.notes.len(), 1);
    }

    #[test]
    fn a_version_that_is_no_text_or_no_lock_is_refused_by_its_side() {
        let said = |merge, versions: &[Vec<u8>; 3]| {
            merged(merge, "Cargo.lock", versions)
                .map_err(|error| atomos_error::said(&error))
                .map(|_| ())
        };
        assert_eq!(
            said(Merge::Rows, &[Vec::new(), vec![0xff], Vec::new()]),
            Err("Cargo.lock: ours's version is not UTF-8".to_owned())
        );
        let versioned = b"version = 4\n".to_vec();
        assert_eq!(
            said(
                Merge::Locks,
                &[Vec::new(), versioned.clone(), versioned.clone()]
            ),
            Ok(()),
            "a base without the file is the empty lock"
        );
        let said = said(
            Merge::Locks,
            &[Vec::new(), versioned, b"name = \"x\"\n".to_vec()],
        );
        assert!(
            said.as_ref()
                .is_err_and(|said| said.starts_with("Cargo.lock: theirs's version is no lock: ")),
            "{said:?}"
        );
    }

    #[test]
    fn a_line_neither_side_wrote_is_said_as_counted() {
        let pieces = [
            Piece::Taken(vec!["a 3".to_owned(), "b".to_owned()]),
            Piece::Conflict(crate::fold::merge::Conflict {
                base: Vec::new(),
                ours: Vec::new(),
                theirs: Vec::new(),
                why: String::new(),
            }),
        ];
        assert_eq!(
            counted(
                &pieces,
                &["a 2".to_owned(), "b".to_owned()],
                &["a 1".to_owned()]
            ),
            ["counted: a 3"]
        );
    }
}
