// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask fold`: the tools a batch of blocks is folded with, each a
//! cherry-pick onto the batch's stack (decision 0252).
//!
//! - `fold merge --kind rows|locks|numbers <FILE>...` -- conflicted files
//!   merged three ways as their kind is: an index whose rows both sides
//!   changed, row by row ([`rows`]); a Cargo lock, package by package
//!   ([`locks`]); a file of counts, number by number ([`numbers`]);
//! - `fold merge --kind rows|locks|numbers --ancestor <FILE> --ours <FILE>
//!   --theirs <FILE> <FILE>` -- the same merge as Git's merge driver runs
//!   it, at every merge, cherry-pick and rebase ([`driver`]); a derived
//!   file's driver is `cargo xtask build derived` in the same form, which
//!   keeps ours's version until the tree is put together ([`crate::derive`]);
//! - `validate fold --onto <STACK> <COMMIT>` -- the stack with a block's
//!   commit picked onto it, checked before it goes on ([`check`]);
//! - `validate fold --base <BASE> <PIN>` -- a pin's translations held to its
//!   base's, the fold's last step before a train's generated files are made
//!   anew ([`translations`]).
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

use atomos_arguments::{
    Argument, Arity, Command, Example, Flag, Invocation, Kind, Operand, Relation,
};
use atomos_output::{Outcome, Output};

use crate::bench::BASE;
use crate::repository;
use crate::task::grammar::{ONTO, TASK_EXITS};
use crate::task::{Misread, operand, operands, required};
use driver::{ANCESTOR, OURS, THEIRS};
use merge::{Lines, Piece};

/// `--kind`: how the files named are merged, as their kind is.
pub static KIND: Flag = Flag::long("kind", "merge the files as KIND is merged")
    .takes(Argument::choice::<Merge>("KIND"));

/// `fold merge`: conflicted files merged three ways, as their kind is --
/// from Git's index, or as Git's merge driver from the files Git hands it.
pub static MERGE: Command = Command {
    description: "Merges each file a pick left in conflict three ways, from the base, ours and \
                  theirs as Git's index holds them: an index's rows row by row, a Cargo lock \
                  package by package, a file of counts number by number. A file merged whole \
                  is written and staged; one with a conflict left is written with Git's markers \
                  and not staged, and a lock that does not merge is left as it was. With \
                  --ancestor, --ours and --theirs it is Git's merge driver of the one path \
                  named: the merge is written into ours's file, and the exit is Git's verdict, \
                  0 merged and 1 in conflict. .gitattributes names which merge each path takes.",
    flags: &[&KIND, &ANCESTOR, &OURS, &THEIRS],
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path).read_as::<String>(),
        Arity::Some,
        "a conflicted file; with Git's versions, the one path they are of",
    )],
    relations: &[
        Relation::AtLeastOne(&[&KIND]),
        // Git's three versions, given together or not at all.
        Relation::Requires(&ANCESTOR, &OURS),
        Relation::Requires(&OURS, &THEIRS),
        Relation::Requires(&THEIRS, &ANCESTOR),
    ],
    examples: &[
        Example {
            line: "cargo xtask fold merge --kind rows docs/QUESTIONS.md",
            says: "the index's rows both sides changed, merged row by row",
        },
        Example {
            line: "cargo xtask fold merge --kind numbers --ancestor %O --ours %A --theirs %B %P",
            says: "the merge driver Git's configuration defines for a file of counts",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "merge",
        "Merge conflicted files three ways, as their kind is merged",
    )
};

/// `validate fold`: the stack held to its checks with a block's commit
/// picked onto it, or a pin's translations held to its base's; attached
/// beneath `validate`.
pub static VALIDATE_FOLD: Command = Command {
    description: "Checks the index after a block's commit was picked onto the stack named by \
                  --onto, whether Git stopped or not: what the pick lost or kept twice, the \
                  repository's rules over the result and the stack before it, and the compile. \
                  With --base, the commit named is a pin, and every message its base \
                  translated is held translated at the pin, where its template holds it: the \
                  fold's last step before a train's generated files are made anew.",
    flags: &[&ONTO, &BASE],
    operands: &[Operand::new(
        Argument::new("COMMIT", Kind::Text).read_as::<String>(),
        Arity::One,
        "the block's commit, as it was made; with --base, the pin",
    )],
    relations: &[
        Relation::AtLeastOne(&[&ONTO, &BASE]),
        Relation::Conflicts(&ONTO, &BASE),
    ],
    examples: &[
        Example {
            line: "cargo xtask validate fold --onto HEAD~1 block",
            says: "the commit at the tip of the branch block, picked onto the stack HEAD~1, \
                   checked",
        },
        Example {
            line: "cargo xtask validate fold --base develop refs/qa/d",
            says: "every translation of develop's still translated at the pin refs/qa/d",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "fold",
        "Hold the stack to its checks after a block's commit is picked",
    )
};

/// The noun `fold`.
pub static FOLD: Command = Command {
    commands: &[&MERGE],
    ..Command::named("fold", "A batch of blocks folded onto a line")
};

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
    /// the tree is put together -- by `cargo xtask build derived`, never by
    /// `fold merge`, whose kinds are the three above.
    Derived,
}

atomos_arguments::choice!(Merge {
    ["rows"] => Rows,
    ["locks"] => Locks,
    ["numbers"] => Numbers,
});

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

/// What `fold merge` or `validate fold` asks, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Merge these paths so.
    Merge(Merge, Vec<String>),
    /// Merge so as Git's driver: the files Git hands it.
    Drive(Merge, driver::Arguments),
    /// Check the index: `commit` picked onto `onto`.
    Verify {
        /// The stack before the pick.
        onto: String,
        /// The block's commit, as it was made.
        commit: String,
    },
    /// Check a pin's translations against its base's.
    CheckPin {
        /// The commit the pin is held to.
        base: String,
        /// The pin.
        pin: String,
    },
}

/// What the command `invocation` names asks, `fold merge` or `validate
/// fold`: or how its driver form is misused, which the tree cannot say.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading of it disagree.
pub fn asked(invocation: &Invocation) -> Result<Result<Asked, driver::Misused>, Misread> {
    if std::ptr::eq(invocation.command(), &raw const VALIDATE_FOLD) {
        let commit = operand(invocation, 0)?;
        return Ok(Ok(match crate::task::optional(invocation, &BASE)? {
            Some(base) => Asked::CheckPin { base, pin: commit },
            None => Asked::Verify {
                onto: required(invocation, &ONTO)?,
                commit,
            },
        }));
    }
    let merge = required(invocation, &KIND)?;
    let paths: Vec<String> = operands(invocation, 0)?;
    Ok(match driver::driven(invocation, &paths)? {
        Ok(Some(arguments)) => Ok(Asked::Drive(merge, arguments)),
        Ok(None) => Ok(Asked::Merge(merge, paths)),
        Err(misused) => Err(misused),
    })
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
                        "kept as ours, a derived file: `cargo xtask build derived` derives it \
                         once the tree is put together"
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

/// `cargo xtask fold merge` and `validate fold`, run in the repository the
/// working directory is in -- or, the driver's form, wherever Git runs
/// it: 0 where every path was merged and staged or the stack holds, 1
/// otherwise, 3 for a driver's form the tree cannot refuse.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let asked = match asked(invocation)? {
        Ok(asked) => asked,
        Err(misused) => {
            output.error(&atomos_error::said(&misused));
            return Ok(ExitCode::from(crate::task::USAGE));
        }
    };
    let held = match asked {
        // Git's driver: the files Git handed it, wherever Git runs it.
        Asked::Drive(merge, arguments) => driver::run(merge, &arguments, output),
        Asked::Merge(merge, paths) => match configured(output) {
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
        Asked::Verify { onto, commit } => {
            match configured(output).and_then(|root| check::check(&root, &onto, &commit, output)) {
                Ok(findings) => findings == 0,
                Err(error) => refuse(output, &error),
            }
        }
        // Commits alone are read: no merge of the fold's runs, nor the
        // work tree.
        Asked::CheckPin { base, pin } => {
            let here = std::env::current_dir().unwrap_or_default();
            match repository::root(&here)
                .map_err(Error::from)
                .and_then(|root| translations::check_pin(&root, &base, &pin, output))
            {
                Ok(findings) => findings == 0,
                Err(error) => refuse(output, &error),
            }
        }
    };
    Ok(if held {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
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
    let named = driver::attributed(root, paths).map_err(|error| vec![error])?;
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
    use std::ffi::OsString;

    use atomos_arguments::{Asked as Read, Choice, Environment, Refusal};

    use super::driver::Misused;
    use super::{Asked, Merge, asked, counted, merged};
    use crate::fold::merge::Piece;

    /// The words of `line`, read by the driver's tree: what `fold merge`'s
    /// or `validate fold`'s handler reads of them -- or how they misuse the
    /// driver's form -- or the reader's refusal.
    fn reading(line: &str) -> Result<Result<Asked, Misused>, atomos_arguments::Error> {
        let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
        match atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        )? {
            Read::Run(invocation) => {
                Ok(asked(&invocation).expect("the tree and the reading agree"))
            }
            other => panic!("{line}: {other:?}"),
        }
    }

    /// What `line` asks, read as a command line that misuses nothing.
    fn read(line: &str) -> Result<Asked, atomos_arguments::Error> {
        reading(line).map(|asked| asked.expect("no misuse"))
    }

    /// How `line` misuses the driver's form, the tree reading it whole.
    fn misused(line: &str) -> Misused {
        reading(line)
            .expect("read")
            .expect_err("a misuse the tree cannot say")
    }

    /// Verifies: CLI-020; decision 0252 as amended 2026-12-28. Technique:
    /// error guessing (the driver's form beside two paths). Oracle: the
    /// program's table: 3 for a misuse the tree cannot refuse, said, and
    /// nothing merged.
    #[test]
    fn a_misused_driver_s_form_ends_in_the_usage_status_saying_why() {
        let words: Vec<OsString> = "fold merge --kind rows --ancestor o --ours a --theirs b x y"
            .split_whitespace()
            .map(OsString::from)
            .collect();
        let Ok(Read::Run(invocation)) = atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        ) else {
            panic!("the driver's form is not read as a run");
        };
        let (output, kept) = atomos_output::Output::kept(false);
        assert_eq!(
            super::run(&invocation, &output).expect("the tree and the reading agree"),
            std::process::ExitCode::from(crate::task::USAGE)
        );
        assert!(
            kept.status()
                .contains("--ancestor, --ours and --theirs are Git's versions of one path"),
            "{}",
            kept.status()
        );
    }

    /// The refusal of `line`, with the usage status.
    fn refused(line: &str) -> Refusal {
        let error = read(line).expect_err(line);
        assert_eq!(error.status, crate::task::USAGE, "{line}");
        error.refusal
    }

    /// Verifies: REQ-CI-507, REQ-CI-508, CLI-020, CLI-021, CLI-027.
    /// Technique: partition (each command; each kind; one path and
    /// several; the flag before and after the operands, and by a prefix;
    /// the driver's form) and a refusal per kind (no kind, a kind of none,
    /// no path, no stack, no commit, a word too many, a version missing,
    /// versions beside two paths, a former spelling). Oracle:
    /// specification (the grammar of `fold merge` and `validate fold` as
    /// the module declares it, decision 0285; gitattributes(5), a merge
    /// driver's `%O %A %B %P`).
    #[test]
    fn a_command_line_of_fold_names_a_merge_s_kind_and_paths_or_a_stack_and_a_commit() {
        assert_eq!(
            read("fold merge --kind rows docs/QUESTIONS.md ci/a.tsv").expect("read"),
            Asked::Merge(
                Merge::Rows,
                vec!["docs/QUESTIONS.md".to_owned(), "ci/a.tsv".to_owned()]
            )
        );
        assert_eq!(
            read("fold merge Cargo.lock --kind=locks").expect("read"),
            Asked::Merge(Merge::Locks, vec!["Cargo.lock".to_owned()])
        );
        assert_eq!(
            read("fold merge --kind num a").expect("read"),
            Asked::Merge(Merge::Numbers, vec!["a".to_owned()])
        );
        let verify = Asked::Verify {
            onto: "HEAD~1".to_owned(),
            commit: "abc".to_owned(),
        };
        assert_eq!(
            read("validate fold --onto HEAD~1 abc").expect("read"),
            verify
        );
        assert_eq!(
            read("validate fold abc --onto HEAD~1").expect("read"),
            verify
        );
        assert_eq!(
            refused("fold merge a.tsv"),
            Refusal::Missing(vec!["--kind".to_owned()])
        );
        assert!(
            matches!(
                refused("fold merge --kind glue a"),
                Refusal::InvalidArgument { of, .. } if of == "--kind"
            ),
            "a kind of none"
        );
        assert_eq!(
            refused("fold merge --kind rows"),
            Refusal::MissingOperand("FILE")
        );
        let pin = Asked::CheckPin {
            base: "develop".to_owned(),
            pin: "refs/qa/d".to_owned(),
        };
        assert_eq!(
            read("validate fold --base develop refs/qa/d").expect("read"),
            pin
        );
        assert_eq!(
            read("validate fold refs/qa/d --base develop").expect("read"),
            pin
        );
        assert_eq!(
            refused("validate fold --base develop"),
            Refusal::MissingOperand("COMMIT")
        );
        assert_eq!(
            refused("validate fold --onto a --base b c"),
            Refusal::Conflict("--onto".to_owned(), "--base".to_owned()),
            "a pick and a pin, never both"
        );
        assert_eq!(
            refused("validate fold abc"),
            Refusal::Missing(vec!["--onto".to_owned(), "--base".to_owned()])
        );
        assert_eq!(
            refused("validate fold --onto HEAD~1"),
            Refusal::MissingOperand("COMMIT")
        );
        assert_eq!(
            refused("validate fold --onto a b c"),
            Refusal::ExtraOperand(OsString::from("c"))
        );
    }

    /// Verifies: CLI-020, CLI-021; decision 0082. Technique: partition
    /// (Git's driver form, misused) and the former spellings. Oracle:
    /// specification (gitattributes(5), a merge driver's `%O %A %B %P`;
    /// no former word taken, decision 0082).
    #[test]
    fn the_driver_s_form_of_fold_reads_one_path_and_no_former_spelling_is_taken() {
        // Git's driver: its three versions and the one path.
        assert_eq!(
            read("fold merge --kind numbers --ancestor o --ours a --theirs b docs/cli.md")
                .expect("read"),
            Asked::Drive(
                Merge::Numbers,
                super::driver::Arguments {
                    base: "o".to_owned(),
                    ours: "a".to_owned(),
                    theirs: "b".to_owned(),
                    path: "docs/cli.md".to_owned(),
                }
            )
        );
        assert_eq!(
            misused(
                "fold merge --kind rows --ancestor .merge_file_1 --ours .merge_file_2 --theirs \
                 .merge_file_3 a b.md"
            ),
            Misused::Paths(2)
        );
        assert_eq!(
            refused("fold merge --kind locks --ancestor o --ours a Cargo.lock"),
            Refusal::Requires("--ours".to_owned(), "--theirs".to_owned())
        );
        for former in [
            "fold rows a",
            "fold check --onto a b",
            "fold check --base develop refs/qa/d",
            "fold verify --onto a b",
            "fold derived a",
            "fold",
        ] {
            assert!(
                matches!(
                    refused(former),
                    Refusal::UnknownCommand { .. } | Refusal::MissingCommand
                ),
                "{former}"
            );
        }
        assert!(
            matches!(
                refused("fold merge --kind derived a"),
                Refusal::InvalidArgument { of, .. } if of == "--kind"
            ),
            "a derived file is no kind of fold merge's: build derived keeps it"
        );
        assert!(
            matches!(
                refused("fold numbers --driver o a b docs/cli.md"),
                Refusal::UnknownCommand { .. }
            ),
            "the driver's former form"
        );
    }

    /// Verifies: CLI-027. Technique: exhaustive (every kind). Oracle:
    /// specification (the choice's words are the words the module
    /// writes each kind with, in order).
    #[test]
    fn every_kind_is_chosen_by_the_word_it_is_written_with() {
        let words: Vec<&str> = Merge::NAMES.iter().map(|group| group[0]).collect();
        let written: Vec<&str> = Merge::VALUES.iter().map(|merge| merge.word()).collect();
        assert_eq!(words, written);
        assert_eq!(words, ["rows", "locks", "numbers"]);
        assert_eq!(Merge::Derived.word(), "derived");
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
