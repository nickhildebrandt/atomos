// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build derived`: every file derived where a tree is put
//! together, written again from the tree in one step -- the rows of
//! `ci/generated.tsv` marked `derived:`, each by its own command
//! ([`Derivation`]); `cargo xtask validate derived` writes nothing and
//! fails where a file is not what its derivation writes now (decision 0252,
//! amended 2026-12-28).
//!
//! A derived file is one no person reads as a statement, written from the
//! tree's own files alone, whose stale copy is sound: the resolved
//! features, which a lane that changed a manifest and forgot to write again
//! carried stale into 105 red stage-2 runs in a week (measurement 0471).
//! It is derived where a tree is put together: its merge keeps ours's copy
//! (`merge=atomos-derived`, [`crate::fold::driver`]), and a fold runs
//! `cargo xtask build derived` as its last step. The merge driver is the
//! same command in the driver's form -- `build derived --ancestor <FILE>
//! --ours <FILE> --theirs <FILE> <FILE>`, as `fold merge` takes Git's
//! versions -- so that one command writes a derived file, whether a person
//! asks it or Git meets the file in a merge, where the tree is not yet
//! whole and ours's version stands. Every tier fails a stale copy,
//! with the change and the command that writes it, until the landing
//! derives each candidate before its run (roadmap M0.538: 01-landqueue,
//! which relaxes the check in the commit that adds that step; the
//! coordinator's ruling of 2026-12-28). A test's golden file is a reviewed
//! expectation, and a page a change of meaning alters is read by its
//! reviewer: neither is derived here, and C-GENERATED-1 refuses a
//! `derived:` row of a generator this program does not run.
//!
//! The table and the attribute are one set: every `derived:` row's file is
//! `merge=atomos-derived` in `.gitattributes`, and every file so named is a
//! `derived:` row's ([`disagreements`]) -- a derived file merged as text
//! would stop a pick, and one kept as ours that nothing derives would stay
//! stale.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::{Argument, Arity, Command, Example, Invocation, Kind, Operand, Relation};
use atomos_conformance::generated::{DERIVATIONS, REGISTRY, registered};
use atomos_output::{Outcome, Output};

use crate::fold::driver::{ANCESTOR, OURS, THEIRS};
use crate::fold::{Merge, driver};
use crate::process::Program;
use crate::repository;
use crate::task::grammar::TASK_EXITS;
use crate::task::{Misread, operands};

/// `build derived`: every derived file written again from the tree, or, as
/// Git's merge driver, a derived file kept as ours had it; attached beneath
/// `build`.
pub static BUILD_DERIVED: Command = Command {
    description: "Writes every file ci/generated.tsv marks derived: again from the tree, each \
                  by its derivation, where it differs, and says the change; a fold's last step. \
                  The table and .gitattributes must name one set of files. With --ancestor, \
                  --ours and --theirs it is the merge driver Git's configuration defines for a \
                  derived file, the one path named: ours's version stands, as the tree it is \
                  derived from is not yet whole, and is derived again once it is.",
    flags: &[&ANCESTOR, &OURS, &THEIRS],
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path).read_as::<String>(),
        Arity::Optional,
        "the derived file Git's versions are of, with --ancestor, --ours and --theirs alone",
    )],
    relations: &[
        // Git's three versions, given together or not at all.
        Relation::Requires(&ANCESTOR, &OURS),
        Relation::Requires(&OURS, &THEIRS),
        Relation::Requires(&THEIRS, &ANCESTOR),
    ],
    examples: &[
        Example {
            line: "cargo xtask build derived",
            says: "every derived file written again from the tree",
        },
        Example {
            line: "cargo xtask build derived --ancestor %O --ours %A --theirs %B %P",
            says: "the merge driver Git's configuration defines for a derived file",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "derived",
        "Write every derived file again from the tree, or keep ours's in a merge",
    )
};

/// `validate derived`: every derived file held to its derivation, writing
/// nothing; attached beneath `validate`.
pub static VALIDATE_DERIVED: Command = Command {
    description: "Writes nothing, and fails where a file ci/generated.tsv marks derived: is not \
                  what its derivation writes from the tree now, byte for byte, saying the change, \
                  or where the table and .gitattributes name other files.",
    examples: &[Example {
        line: "cargo xtask validate derived",
        says: "every derived file held to what the tree derives",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "derived",
        "Hold every derived file to what the tree derives",
    )
};

/// A derivation `cargo xtask build derived` runs: one of the generators a
/// `derived:` row may name ([`DERIVATIONS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derivation {
    /// What cargo resolves, the features each build root turns on, from
    /// the workspace's manifests and lock ([`crate::features`]).
    ResolvedFeatures,
}

impl Derivation {
    /// Every one.
    pub const ALL: [Self; 1] = [Self::ResolvedFeatures];

    /// Its command, as a row of the registry names it.
    #[must_use]
    pub fn command(self) -> &'static str {
        match self {
            Self::ResolvedFeatures => atomos_cargo::resolved::REGENERATE,
        }
    }

    /// The derivation a row's `generator` names.
    #[must_use]
    pub fn of(generator: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|derivation| derivation.command() == generator)
    }

    /// The file's text, as it derives it from the workspace at `root`,
    /// asking `cargo`.
    ///
    /// # Errors
    ///
    /// What it is derived from could not be read or asked.
    pub fn derived(self, root: &Path, cargo: &Program) -> Result<String, Error> {
        match self {
            Self::ResolvedFeatures => Ok(crate::features::generated(root, cargo)?.resolved),
        }
    }
}

/// A derived file: its path, from the repository's root, and how it is
/// derived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    /// The file.
    pub path: String,
    /// How.
    pub derivation: Derivation,
}

/// Why the derived files could not be read, derived or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The repository could not be read.
    #[error(transparent)]
    Repository(#[from] repository::Error),
    /// The registry could not be read.
    #[error("{REGISTRY} could not be read")]
    Unregistered(#[source] std::io::Error),
    /// A `derived:` row of a generator this program does not run.
    #[error(
        "{path}: `derived:` names `{generator}`, which `cargo xtask build derived` does not run: \
         it runs {}", DERIVATIONS.join(", ")
    )]
    Underived {
        /// The row's path.
        path: String,
        /// Its generator.
        generator: String,
    },
    /// The table and the attribute name other files.
    #[error("{}", .0.join("; "))]
    Disagreeing(Vec<String>),
    /// What a file is derived from could not be read or asked.
    #[error(transparent)]
    Features(#[from] crate::features::Error),
    /// A file could not be read or written.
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

/// The derived files the registry `text` names, in its order.
///
/// # Errors
///
/// [`Error::Underived`] for a `derived:` row whose generator is no
/// [`Derivation`].
pub fn rows(text: &str) -> Result<Vec<Derived>, Error> {
    registered(text)
        .into_iter()
        .filter(|row| row.derived)
        .map(|row| {
            Derivation::of(&row.generator)
                .map(|derivation| Derived {
                    path: row.path.clone(),
                    derivation,
                })
                .ok_or(Error::Underived {
                    path: row.path,
                    generator: row.generator,
                })
        })
        .collect()
}

/// The files of the repository at `root` that `.gitattributes` names
/// `merge=atomos-derived`, as Git reads the attribute: the index's files
/// and its `.gitattributes` where `cached`; otherwise the work tree's, a
/// file Git does not ignore among them though not yet added. The table's
/// `rows` are asked as well, a derived file not yet in the tree among
/// them: its attribute holds before it is first derived.
///
/// # Errors
///
/// Git could not be asked.
pub fn attributed(root: &Path, cached: bool, rows: &[Derived]) -> Result<BTreeSet<String>, Error> {
    let listed: &[&str] = if cached {
        &["ls-files", "-z"]
    } else {
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ]
    };
    let mut files = repository::asked(root, listed, None)?;
    for row in rows {
        files.extend_from_slice(row.path.as_bytes());
        files.push(0);
    }
    let mut asked = vec!["check-attr", "-z", "--stdin"];
    if cached {
        asked.push("--cached");
    }
    asked.push(driver::ATTRIBUTE);
    let answer = repository::asked(root, &asked, Some(files))?;
    let fields: Vec<&[u8]> = answer.split(|byte| *byte == 0).collect();
    // Three fields a path, `<path> NUL merge NUL <value> NUL`.
    Ok(fields
        .as_chunks::<3>()
        .0
        .iter()
        .filter(|[_, _, value]| *value == Merge::Derived.driver().as_bytes())
        .map(|[path, _, _]| String::from_utf8_lossy(path).into_owned())
        .collect())
}

/// Where the table `rows` and the files `attributed` disagree, each said.
#[must_use]
pub fn disagreements(rows: &[Derived], attributed: &BTreeSet<String>) -> Vec<String> {
    let mut said = Vec::new();
    for row in rows.iter().filter(|row| !attributed.contains(&row.path)) {
        said.push(format!(
            "{} is derived ({REGISTRY}), and .gitattributes names no merge={} for it: a pick \
             would stop on it",
            row.path,
            Merge::Derived.driver()
        ));
    }
    for path in attributed {
        if !rows.iter().any(|row| &row.path == path) {
            said.push(format!(
                "{path}: .gitattributes names merge={}, and no `derived:` row of {REGISTRY} says \
                 how it is derived: nothing would derive it again",
                Merge::Derived.driver()
            ));
        }
    }
    said
}

/// The first lines one text holds and the other does not, each way: what
/// is said of a derived file that differs, a line each after `- ` (the
/// file's) or `+ ` (the derivation's).
#[must_use]
pub fn change(held: &str, derived: &str) -> String {
    let apart = |one: &str, other: &str| -> Vec<String> {
        let other: BTreeSet<&str> = other.lines().collect();
        one.lines()
            .filter(|line| !other.contains(line))
            .take(5)
            .map(str::to_owned)
            .collect()
    };
    let mut lines = String::new();
    for (sign, lines_apart) in [('-', apart(held, derived)), ('+', apart(derived, held))] {
        for line in lines_apart {
            let _ = write!(lines, "\n{sign} {line}");
        }
    }
    lines
}

/// What `derived` is as the workspace at `root` holds it, against its
/// derivation by `cargo`: its derived text, and the file's where it is
/// there.
///
/// # Errors
///
/// The file could not be read, or not derived.
pub fn compared(
    root: &Path,
    derived: &Derived,
    cargo: &Program,
) -> Result<(String, Option<String>), Error> {
    let fresh = derived.derivation.derived(root, cargo)?;
    let path = root.join(&derived.path);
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
    Ok((fresh, held))
}

/// The `deps` stage's judgement over the repository at `root` -- the
/// table and the attribute read from the index -- and the workspace's copy
/// at `exported`, its derivations asked of `cargo`: its findings into
/// `failed` and the rest into `noted`.
///
/// # Errors
///
/// The index, the attribute or a file could not be read, or a file not
/// derived.
pub fn judge(
    root: &Path,
    exported: &Path,
    cargo: &Program,
    failed: &mut Vec<String>,
    noted: &mut Vec<String>,
) -> Result<(), Error> {
    let rows = index_rows(root)?;
    failed.extend(disagreements(&rows, &attributed(root, true, &rows)?));
    for row in &rows {
        let (fresh, held) = compared(exported, row, cargo)?;
        if held.as_deref() == Some(fresh.as_str()) {
            noted.push(format!("{} is as derived, byte for byte", row.path));
            continue;
        }
        failed.push(format!(
            "{} is not as derived: `cargo xtask build derived` writes it{}",
            row.path,
            change(held.as_deref().unwrap_or_default(), &fresh)
        ));
    }
    Ok(())
}

/// The derived files the index's registry of the repository at `root`
/// names.
///
/// # Errors
///
/// The index could not be read, or a row names no derivation.
fn index_rows(root: &Path) -> Result<Vec<Derived>, Error> {
    let tree = repository::index(root, &[REGISTRY])?;
    let text = tree
        .under(&[REGISTRY])
        .next()
        .map_or_else(String::new, |(_, bytes)| {
            String::from_utf8_lossy(bytes).into_owned()
        });
    rows(&text)
}

/// Every derived file of the work tree at `root`, written again where it
/// differs -- or, `check`, only compared -- each said to `output`:
/// whether every one was as derived, or written.
///
/// # Errors
///
/// The registry, the attribute or a file could not be read, the table and
/// the attribute disagree, or a file could not be derived or written.
pub fn derived(root: &Path, check: bool, cargo: &Program, output: &Output) -> Result<bool, Error> {
    let text = std::fs::read_to_string(root.join(REGISTRY)).map_err(Error::Unregistered)?;
    let rows = rows(&text)?;
    let disagreeing = disagreements(&rows, &attributed(root, false, &rows)?);
    if !disagreeing.is_empty() {
        return Err(Error::Disagreeing(disagreeing));
    }
    let mut held = true;
    for row in &rows {
        let (fresh, was) = compared(root, row, cargo)?;
        if was.as_deref() == Some(fresh.as_str()) {
            output.outcome(Outcome::Held, &row.path, "as derived, byte for byte");
            continue;
        }
        let change = change(was.as_deref().unwrap_or_default(), &fresh);
        if check {
            held = false;
            output.outcome(Outcome::Failed, &row.path, "not as derived");
        } else {
            let path = root.join(&row.path);
            std::fs::write(&path, &fresh).map_err(|source| Error::File {
                path: path.clone(),
                done: "written",
                source,
            })?;
            output.outcome(Outcome::Held, &row.path, "derived anew");
        }
        output.relayed(change.trim_start_matches('\n'));
    }
    Ok(held)
}

/// What `build derived` or `validate derived` asks, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Every derived file written again from the tree -- or, `check`, only
    /// compared.
    Derive {
        /// Write nothing; fail where a file differs.
        check: bool,
    },
    /// Git's merge driver of a derived file: the files Git hands it.
    Drive(driver::Arguments),
}

/// What the command `invocation` names asks, `build derived` or `validate
/// derived`: or how its driver's form is misused, which the tree cannot
/// say -- a path without Git's versions, or versions without one path.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading of it disagree.
pub fn asked(invocation: &Invocation) -> Result<Result<Asked, driver::Misused>, Misread> {
    if std::ptr::eq(invocation.command(), &raw const VALIDATE_DERIVED) {
        return Ok(Ok(Asked::Derive { check: true }));
    }
    let paths: Vec<String> = operands(invocation, 0)?;
    Ok(match driver::driven(invocation, &paths)? {
        Ok(Some(arguments)) => Ok(Asked::Drive(arguments)),
        Ok(None) => match paths.into_iter().next() {
            Some(path) => Err(driver::Misused::Unversioned(path)),
            None => Ok(Asked::Derive { check: false }),
        },
        Err(misused) => Err(misused),
    })
}

/// `cargo xtask build derived` and `validate derived`: 0 every file as
/// derived or written, 1 one that differs under `validate` or that could
/// not be derived. In the driver's form, `build derived` with Git's
/// versions and the path: 0, ours's version kept, or 1 where it could not
/// be read; 3 for a driver's form the tree cannot refuse.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let check = match asked(invocation)? {
        Ok(Asked::Derive { check }) => check,
        // Git's driver: the files Git handed it, wherever Git runs it.
        Ok(Asked::Drive(arguments)) => {
            return Ok(if driver::run(Merge::Derived, &arguments, output) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
        Err(misused) => {
            output.error(&atomos_error::said(&misused));
            return Ok(ExitCode::from(crate::task::USAGE));
        }
    };
    let here = std::env::current_dir().unwrap_or_default();
    // The cargo that runs the driver, as a person's own cargo would.
    let cargo = Program::new(std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")));
    let ran = repository::root(&here)
        .map_err(Error::from)
        .and_then(|root| derived(&root, check, &cargo, output));
    Ok(match ran {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;

    use atomos_arguments::{Asked as Read, Environment, Refusal};
    use atomos_conformance::generated::DERIVATIONS;

    use super::{Asked, Derivation, Derived, Error, asked, change, disagreements, rows};
    use crate::fold::driver::{Arguments, Misused};

    /// The words of `line`, read by the driver's tree: what `build
    /// derived`'s or `validate derived`'s handler reads of them -- or how
    /// they misuse the driver's form -- or the reader's refusal.
    fn read(line: &str) -> Result<Result<Asked, Misused>, atomos_arguments::Error> {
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

    /// Verifies: CLI-020; decision 0252 as amended 2026-12-28. Technique:
    /// error guessing (the driver's form misused, Git's versions that cannot
    /// be read). Oracle: the program's table -- 3 for a misuse the tree
    /// cannot refuse, said; 1 where the merge cannot be made, ours left.
    #[test]
    fn a_misused_or_unreadable_driver_s_form_ends_without_deriving() {
        let run = |line: &str| {
            let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
            let Ok(Read::Run(invocation)) = atomos_arguments::read(
                &crate::task::grammar::PROGRAM,
                &words,
                &Environment::default(),
            ) else {
                panic!("{line} is not read as a run");
            };
            let (output, kept) = atomos_output::Output::kept(false);
            let code = super::run(&invocation, &output).expect("the tree and the reading agree");
            (code, kept.status())
        };
        let (code, said) = run("build derived data/derived.tsv");
        assert_eq!(code, std::process::ExitCode::from(crate::task::USAGE));
        assert!(
            said.contains("data/derived.tsv: a path is named only as Git's merge driver names it"),
            "{said}"
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let gone = directory.path().join("gone");
        let gone = gone.display();
        let (code, said) = run(&format!(
            "build derived --ancestor {gone} --ours {gone} --theirs {gone} data/derived.tsv"
        ));
        assert_eq!(code, std::process::ExitCode::FAILURE);
        assert!(said.contains("left in conflict as ours had it"), "{said}");
    }

    /// Verifies: CLI-020, CLI-021; decision 0252 as amended 2026-12-28
    /// (one command writes a derived file, a person's or Git's driver's).
    /// Technique: partition (each command; the driver's form, its flags in
    /// any order) and a refusal per kind (a version missing, a path without
    /// versions, versions without a path or beside two, an operand of
    /// validate, a former spelling). Oracle: specification (the grammar of
    /// `build derived` and `validate derived` as the module declares it,
    /// decision 0285; gitattributes(5), a merge driver's `%O %A %B %P`).
    #[test]
    fn a_command_line_of_derived_derives_checks_or_drives_one_path() {
        assert_eq!(
            read("build derived").expect("read"),
            Ok(Asked::Derive { check: false })
        );
        assert_eq!(
            read("validate derived").expect("read"),
            Ok(Asked::Derive { check: true })
        );
        let driven = Ok(Asked::Drive(Arguments {
            base: ".merge_file_1".to_owned(),
            ours: ".merge_file_2".to_owned(),
            theirs: ".merge_file_3".to_owned(),
            path: "data/derived.tsv".to_owned(),
        }));
        assert_eq!(
            read(
                "build derived --ancestor .merge_file_1 --ours .merge_file_2 --theirs \
                 .merge_file_3 data/derived.tsv"
            )
            .expect("read"),
            driven
        );
        assert_eq!(
            read(
                "build derived data/derived.tsv --theirs .merge_file_3 --ours .merge_file_2 \
                 --ancestor .merge_file_1"
            )
            .expect("read"),
            driven
        );
        assert_eq!(
            read("build derived data/derived.tsv").expect("read"),
            Err(Misused::Unversioned("data/derived.tsv".to_owned()))
        );
        assert_eq!(
            read("build derived --ancestor o --ours a --theirs b").expect("read"),
            Err(Misused::Paths(0))
        );
        let refused = |line: &str| {
            let error = read(line).expect_err(line);
            assert_eq!(error.status, crate::task::USAGE, "{line}");
            error.refusal
        };
        assert_eq!(
            refused("build derived --ancestor o --ours a x"),
            Refusal::Requires("--ours".to_owned(), "--theirs".to_owned())
        );
        assert_eq!(
            refused("build derived --ancestor o --ours a --theirs b x y"),
            Refusal::ExtraOperand(OsString::from("y"))
        );
        assert!(matches!(
            refused("validate derived x"),
            Refusal::ExtraOperand(_)
        ));
        assert!(matches!(
            refused("validate derived --ours a"),
            Refusal::Scan(_)
        ));
        for former in ["derive", "derive --check", "fold derived --driver o a b x"] {
            assert!(
                matches!(
                    refused(former),
                    Refusal::UnknownCommand { .. } | Refusal::Scan(_)
                ),
                "{former}"
            );
        }
    }

    /// Verifies: the derivations this program runs are the generators a
    /// `derived:` row may name, the one declaration both read. Technique:
    /// exhaustive. Oracle: C-GENERATED-1's `DERIVATIONS`.
    #[test]
    fn every_derivation_the_registry_allows_is_one_this_program_runs() {
        let commands: Vec<&str> = Derivation::ALL
            .into_iter()
            .map(Derivation::command)
            .collect();
        assert_eq!(commands, DERIVATIONS);
        for command in DERIVATIONS {
            assert!(Derivation::of(command).is_some(), "{command}");
        }
        assert_eq!(
            Derivation::of("cargo xtask build generated host-tools"),
            None
        );
    }

    /// Verifies: the derived rows are those the registry marks, and a
    /// row of a generator this program does not run is refused.
    /// Technique: partition -- a derived row, a row that is not, a
    /// derived row of another generator. Oracle: specification.
    #[test]
    fn the_derived_rows_are_read_and_one_no_derivation_runs_is_refused() {
        let head = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[held:]\t[derived:]\twhy\n";
        let read = rows(&format!(
            "{head}a.tsv\tcargo xtask build features\tCargo.lock\tderived: pure\tit\n\
             docs/b.md\tcargo xtask build generated host-tools\tci/tools.tsv\tit\n"
        ))
        .expect("read");
        assert_eq!(
            read,
            [Derived {
                path: "a.tsv".to_owned(),
                derivation: Derivation::ResolvedFeatures
            }]
        );
        let refused = rows(&format!(
            "{head}docs/b.md\tcargo xtask build generated host-tools\tci/tools.tsv\tderived: \
             no\tit\n"
        ))
        .expect_err("refused");
        assert!(matches!(refused, Error::Underived { .. }), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            "docs/b.md: `derived:` names `cargo xtask build generated host-tools`, which `cargo \
             xtask build derived` does not run: it runs cargo xtask build features"
        );
    }

    /// Verifies: the table and the attribute are held to one set, each
    /// way. Technique: partition -- agreeing, a row the attribute misses,
    /// an attribute no row names. Oracle: specification.
    #[test]
    fn the_table_and_the_attribute_name_one_set() {
        let row = Derived {
            path: "a.tsv".to_owned(),
            derivation: Derivation::ResolvedFeatures,
        };
        let set = |paths: &[&str]| -> BTreeSet<String> {
            paths.iter().map(|path| (*path).to_owned()).collect()
        };
        assert_eq!(
            disagreements(std::slice::from_ref(&row), &set(&["a.tsv"])),
            Vec::<String>::new()
        );
        assert_eq!(
            disagreements(std::slice::from_ref(&row), &set(&[])),
            [
                "a.tsv is derived (ci/generated.tsv), and .gitattributes names no \
              merge=atomos-derived for it: a pick would stop on it"
            ]
        );
        assert_eq!(
            disagreements(&[], &set(&["b.tsv"])),
            [
                "b.tsv: .gitattributes names merge=atomos-derived, and no `derived:` row of \
              ci/generated.tsv says how it is derived: nothing would derive it again"
            ]
        );
    }

    /// Verifies: the change is said line by line each way. Technique:
    /// example. Oracle: specification.
    #[test]
    fn a_stale_copy_is_said_with_its_change() {
        assert_eq!(change("a\nb\n", "a\nc\n"), "\n- b\n+ c");
        assert_eq!(change("a\n", "a\n"), "");
    }
}
