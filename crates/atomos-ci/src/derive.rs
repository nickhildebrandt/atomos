// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask derive [--check]`: every file derived where a tree is put
//! together, written again from the tree in one step -- the rows of
//! `ci/generated.tsv` marked `derived:`, each by its own command
//! ([`Derivation`]); `--check` writes nothing and fails where a file is not
//! what its derivation writes now (decision 0252, amended 2026-12-28).
//!
//! A derived file is one no person reads as a statement, written from the
//! tree's own files alone, whose stale copy is sound: the resolved
//! features, which a lane that changed a manifest and forgot to write again
//! carried stale into 105 red stage-2 runs in a week (measurement 0471),
//! and the release set the same command writes beside them. A derivation
//! writes each of its files in one run, which every row of its files reads
//! ([`derivations`]).
//! It is derived where a tree is put together: its merge keeps ours's copy
//! (`merge=atomos-derived`, [`crate::fold::driver`]), and a fold runs
//! `cargo xtask derive` as its last step. Every tier fails a stale copy,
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

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_conformance::generated::{DERIVATIONS, REGISTRY, registered};
use atomos_output::{Outcome, Output};

use crate::fold::{Merge, driver};
use crate::process::Program;
use crate::repository;

/// A derivation `cargo xtask derive` runs: one of the generators a
/// `derived:` row may name ([`DERIVATIONS`]), which writes one file or
/// more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derivation {
    /// What cargo resolves, the features each build root turns on, from
    /// the workspace's manifests and lock, and the release set it resolves
    /// the root `release` of ([`crate::features`]).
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

    /// The files it writes, each by its path from the repository's root
    /// with its text, as it derives them from the workspace at `root`,
    /// asking `cargo`.
    ///
    /// # Errors
    ///
    /// What they are derived from could not be read or asked.
    pub fn derived(
        self,
        root: &Path,
        cargo: &Program,
    ) -> Result<Vec<(&'static str, String)>, Error> {
        match self {
            Self::ResolvedFeatures => {
                let generated = crate::features::generated(root, cargo)?;
                Ok(vec![
                    (atomos_cargo::resolved::PATH, generated.resolved),
                    (crate::release::set::PATH, generated.set),
                ])
            }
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
        "{path}: `derived:` names `{generator}`, which `cargo xtask derive` does not run: it \
         runs {}", DERIVATIONS.join(", ")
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
    /// A `derived:` row of a file its generator does not write.
    #[error(
        "{path}: `derived:` names `{generator}`, which writes no such file: it writes {}",
        written.join(", ")
    )]
    Unwritten {
        /// The row's path.
        path: String,
        /// Its generator.
        generator: &'static str,
        /// The files the generator writes.
        written: Vec<&'static str>,
    },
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

/// What each derivation of `rows` writes of the workspace at `root`, by
/// `cargo`: each file's text by its path, every derivation run once, however
/// many of its files the rows name.
///
/// # Errors
///
/// What a file is derived from could not be read or asked.
pub fn derivations(
    root: &Path,
    rows: &[Derived],
    cargo: &Program,
) -> Result<BTreeMap<&'static str, String>, Error> {
    let mut run = BTreeSet::new();
    let mut written = BTreeMap::new();
    for row in rows {
        if run.insert(row.derivation.command()) {
            written.extend(row.derivation.derived(root, cargo)?);
        }
    }
    Ok(written)
}

/// What `derived` is as the workspace at `root` holds it, against the
/// texts its derivation wrote, `written` ([`derivations`]): its derived
/// text, and the file's where it is there.
///
/// # Errors
///
/// The file could not be read, or its derivation writes no such file.
pub fn compared(
    root: &Path,
    derived: &Derived,
    written: &BTreeMap<&'static str, String>,
) -> Result<(String, Option<String>), Error> {
    let Some(fresh) = written.get(derived.path.as_str()).cloned() else {
        return Err(Error::Unwritten {
            path: derived.path.clone(),
            generator: derived.derivation.command(),
            written: written.keys().copied().collect(),
        });
    };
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
    let written = derivations(exported, &rows, cargo)?;
    for row in &rows {
        let (fresh, held) = compared(exported, row, &written)?;
        if held.as_deref() == Some(fresh.as_str()) {
            noted.push(format!("{} is as derived, byte for byte", row.path));
            continue;
        }
        failed.push(format!(
            "{} is not as derived: `cargo xtask derive` writes it{}",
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
pub fn run(root: &Path, check: bool, cargo: &Program, output: &Output) -> Result<bool, Error> {
    let text = std::fs::read_to_string(root.join(REGISTRY)).map_err(Error::Unregistered)?;
    let rows = rows(&text)?;
    let disagreeing = disagreements(&rows, &attributed(root, false, &rows)?);
    if !disagreeing.is_empty() {
        return Err(Error::Disagreeing(disagreeing));
    }
    let written = derivations(root, &rows, cargo)?;
    let mut held = true;
    for row in &rows {
        let (fresh, was) = compared(root, row, &written)?;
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

/// `cargo xtask derive [--check]`: 0 every file as derived or written, 1
/// one that differs under `--check` or that could not be derived, 3 a
/// usage error.
pub fn task(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let check = match arguments {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => {
            output.error("derive takes one option: --check");
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let here = std::env::current_dir().unwrap_or_default();
    // The cargo that runs the driver, as a person's own cargo would.
    let cargo = Program::new(std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")));
    let ran = repository::root(&here)
        .map_err(Error::from)
        .and_then(|root| run(&root, check, &cargo, &output));
    match ran {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use atomos_conformance::generated::DERIVATIONS;

    use super::{Derivation, Derived, Error, change, compared, disagreements, rows};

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
        assert_eq!(Derivation::of("cargo xtask generate host-tools"), None);
    }

    /// Verifies: the derived rows are those the registry marks, and a
    /// row of a generator this program does not run is refused.
    /// Technique: partition -- a derived row, a row that is not, a
    /// derived row of another generator. Oracle: specification.
    #[test]
    fn the_derived_rows_are_read_and_one_no_derivation_runs_is_refused() {
        let head = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[held:]\t[derived:]\twhy\n";
        let read = rows(&format!(
            "{head}a.tsv\tcargo xtask features regenerate\tCargo.lock\tderived: pure\tit\n\
             docs/b.md\tcargo xtask generate host-tools\tci/tools.tsv\tit\n"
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
            "{head}docs/b.md\tcargo xtask generate host-tools\tci/tools.tsv\tderived: no\tit\n"
        ))
        .expect_err("refused");
        assert!(matches!(refused, Error::Underived { .. }), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            "docs/b.md: `derived:` names `cargo xtask generate host-tools`, which `cargo xtask \
             derive` does not run: it runs cargo xtask features regenerate"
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

    /// Verifies: a row is held to the text its derivation wrote of its
    /// own path, and a row of a file the derivation does not write is
    /// refused with the files it does. Technique: partition -- a path the
    /// derivation wrote, one it did not. Oracle: specification.
    #[test]
    fn a_row_takes_its_own_file_of_its_derivation_and_one_it_does_not_write_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let written = BTreeMap::from([("a.tsv", "a\n".to_owned()), ("b.tsv", "b\n".to_owned())]);
        let row = |path: &str| Derived {
            path: path.to_owned(),
            derivation: Derivation::ResolvedFeatures,
        };
        std::fs::write(directory.path().join("b.tsv"), "old\n").expect("written");
        assert_eq!(
            compared(directory.path(), &row("b.tsv"), &written).expect("compared"),
            ("b\n".to_owned(), Some("old\n".to_owned()))
        );
        assert_eq!(
            compared(directory.path(), &row("a.tsv"), &written).expect("compared"),
            ("a\n".to_owned(), None)
        );
        let refused = compared(Path::new("/"), &row("c.tsv"), &written).expect_err("refused");
        assert!(matches!(refused, Error::Unwritten { .. }), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            "c.tsv: `derived:` names `cargo xtask features regenerate`, which writes no such \
             file: it writes a.tsv, b.tsv"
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
