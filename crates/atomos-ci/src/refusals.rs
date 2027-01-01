// SPDX-License-Identifier: Apache-2.0

//! The `clippy` stage's job of the products' refusals (CONTRIBUTING §7a
//! rule 17, roadmap M0.263 and M0.266): a path of the owner table refused
//! in the product's code of named crates alone -- each library, program
//! and build script, compiled without its tests -- refused there by
//! Clippy, by its resolved path, however it is imported, renamed or written
//! in a macro.
//!
//! What a crate's product may not call is the table's, `ci/owners.tsv`, a
//! row whose fourth column says `product of <crate>,...`; what Clippy reads
//! for those crates is the configuration the table generates for them
//! ([`atomos_conformance::owners::products`]): `clippy.toml` as the index
//! holds it, with those rows' refusals beside the workspace's. Both are
//! read from the index, the tree the next commit would be (defect D9 of the
//! CI research). Clippy is pointed at each configuration for the crates it
//! is theirs, over their product's code alone and with the `clippy` stage's
//! own levels: a test, which makes its fixtures on the disk, is the stage's
//! other pass's. Clippy reads one configuration for a crate, so a
//! configuration of a crate's own in the tree, which would be read in the
//! table's place, is the rule's to refuse; this job's is never in the tree.
//!
//! ## A place of its own for each set of crates, kept from run to run
//!
//! Clippy takes the directory its configuration's variable names, and the
//! file it reads there, as inputs of each crate it compiles: another
//! directory, or the file written again, is a change, and so is the
//! variable unset, as the stage's other pass runs. So each set of crates has a place of its
//! own below [`BUILD`], named by those crates and the same from run to run:
//! its configuration, written there only where it differs from what is
//! there, and the build Clippy makes with it -- never the workspace's,
//! which the other pass would find changed by every run of this one, and
//! never another set's, which differs by its variable. A run with the same
//! table compiles nothing again; a table that changed a set's refusals
//! lints that set again, as a changed input is.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use atomos_conformance::owners::{self, CLIPPY, CONFIGURATION_VARIABLE, Product, TABLE};

use crate::process::Program;
use crate::repository;
use crate::run::Outcome;

/// How long Clippy may take over one configuration's crates: their product
/// and what it depends on built by `cargo check` and linted, in a build
/// directory of their own.
const BOUND: Duration = Duration::from_mins(30);

/// The directory of the products' places, below cargo's target directory.
pub const PLACES: &str = "clippy-refusals";

/// [`PLACES`] as the plan names the job's build directory
/// ([`crate::plan::Need::build`]), below `target`.
pub const BUILD: &str = "target/clippy-refusals";

/// The build directory of a set's place, beside its configuration.
const BUILT: &str = "build";

/// The levels the `clippy` stage gives the workspace's product, the three
/// lints of the table's refusals last, so that nothing in a manifest
/// lowers them.
const LEVELS: [&str; 10] = [
    "-D",
    "warnings",
    "-D",
    "clippy::pedantic",
    "-D",
    "clippy::disallowed_methods",
    "-D",
    "clippy::disallowed_types",
    "-D",
    "clippy::disallowed_macros",
];

/// Where the job of the repository at `root` keeps each set of crates'
/// place ([`place`]): below cargo's target directory, beside the runs and
/// in none of them, so that a run finds the configuration and the build the
/// run before it left.
#[must_use]
pub fn places(root: &Path) -> PathBuf {
    crate::task::target_directory(root).join(PLACES)
}

/// The job as the driver runs it on the repository at `root`: [`run`], each
/// set of crates in its place of [`places`], by cargo itself.
#[must_use]
pub fn job(root: &Path, log: File, stop: &Arc<AtomicBool>) -> Outcome {
    run(root, &places(root), &Program::cargo(), log, stop)
}

/// The products' refusals of the repository at `root`, each set of crates
/// in its place below `directory` ([`place`]), `cargo` the program asked,
/// what Clippy said written to `log`; ended once `stop` is set.
#[must_use]
pub fn run(
    root: &Path,
    directory: &Path,
    cargo: &Program,
    mut log: File,
    stop: &Arc<AtomicBool>,
) -> Outcome {
    let products = match read(root) {
        Ok(products) => products,
        Err(error) => return failed(&mut log, &atomos_error::said(&error)),
    };
    if products.is_empty() {
        let _ = writeln!(
            log,
            "        no crate's product is refused a path of its own"
        );
        return Outcome::Passed;
    }
    for product in &products {
        let written = place(directory, &product.crates);
        if let Err(error) = kept(&written, &product.configuration) {
            return failed(
                &mut log,
                &format!(
                    "the configuration of {} could not be written to {}: {}",
                    product.crates.join(", "),
                    written.display(),
                    atomos_error::said(&error)
                ),
            );
        }
        let clippy = cargo
            .clone()
            .args(arguments(&product.crates, &written.join(BUILT)))
            .env(CONFIGURATION_VARIABLE, &written)
            .current_dir(root)
            .until(Arc::clone(stop));
        let crates = product.crates.join(", ");
        match clippy.output(BOUND) {
            Ok(said) => {
                let _ = log.write_all(&said.output);
                let _ = log.write_all(&said.errors);
                if !said.exit.success() {
                    return failed(
                        &mut log,
                        &format!(
                            "the product of {crates} calls or names what ci/owners.tsv refuses \
                             it, or fails the stage's levels: what Clippy said is above"
                        ),
                    );
                }
                let _ = writeln!(
                    log,
                    "        the product of {crates}: refused nothing it calls"
                );
            }
            Err(error) => {
                return failed(
                    &mut log,
                    &format!(
                        "Clippy over the product of {crates} could not be run: {}",
                        atomos_error::said(&error)
                    ),
                );
            }
        }
    }
    Outcome::Passed
}

/// The place of the set `crates` below `directory`: named by the crates,
/// so that the same set has the same place in every run.
#[must_use]
pub fn place(directory: &Path, crates: &[String]) -> PathBuf {
    directory.join(crates.join("+"))
}

/// `configuration` as Clippy's file in `directory`, made where it is not,
/// written only where what is there differs: the file Clippy reads is left
/// as it was where it says the same.
///
/// # Errors
///
/// Its directory could not be made, or the file not written.
fn kept(directory: &Path, configuration: &str) -> Result<(), std::io::Error> {
    let path = directory.join(CLIPPY);
    if std::fs::read_to_string(&path).is_ok_and(|there| there == configuration) {
        return Ok(());
    }
    std::fs::create_dir_all(directory)?;
    std::fs::write(path, configuration)
}

/// What Clippy is handed for the product's code of `crates`, built in
/// `build`: each crate's library, programs and build script, with every
/// feature, without its tests, at the stage's levels -- and those crates
/// alone: a crate of the workspace they depend on is compiled, never
/// linted with their configuration, as the engine's recipes read their own
/// format through the parser the engine's product may not call.
#[must_use]
pub fn arguments(crates: &[String], build: &Path) -> Vec<String> {
    let mut arguments: Vec<String> = ["clippy", "--locked", "--all-features", "--no-deps"]
        .map(str::to_owned)
        .to_vec();
    arguments.extend([
        "--target-dir".to_owned(),
        build.to_string_lossy().into_owned(),
    ]);
    for name in crates {
        arguments.extend(["-p".to_owned(), name.clone()]);
    }
    arguments.push("--".to_owned());
    arguments.extend(LEVELS.map(str::to_owned));
    arguments
}

atomos_error::error! {
    /// Why the job has nothing to judge the products by.
    #[derive(Debug)]
    enum Unjudged {
        /// Git could not read the index.
        #[error("the index could not be read")]
        Index(#[from] repository::Error),
        /// The index holds no such file.
        #[error("{path} is not in the index")]
        Absent {
            /// The file, from the repository's root.
            path: &'static str,
        },
        /// A line of the owner table is no row.
        #[error(
            "{}:{line}: {message} -- the lint stage's rule of \u{a7}7a rule 17 says each such line",
            TABLE
        )]
        Unread {
            /// The line, from one.
            line: usize,
            /// What the rule says of it.
            message: String,
        },
        /// The workspace's configuration holds no region of the table's.
        #[error(
            "{} holds no one region of the owner table's entries: the lint stage's rule of \u{a7}7a \
             rule 17 says where",
            CLIPPY
        )]
        Unregioned,
    }
}

/// The configurations the owner table generates for the products of the
/// repository at `root`, both read from its index.
///
/// # Errors
///
/// [`Unjudged`]: the index unread, a file not in it, a line of the table no
/// row, or the workspace's configuration without the table's region.
fn read(root: &Path) -> Result<Vec<Product>, Unjudged> {
    let index = repository::index(root, &[TABLE, CLIPPY])?;
    let text = |path: &'static str| {
        index
            .file(path)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .ok_or(Unjudged::Absent { path })
    };
    let (table, unread) = owners::read(&text(TABLE)?);
    if let Some(finding) = unread.into_iter().next() {
        return Err(Unjudged::Unread {
            line: finding.line,
            message: finding.message,
        });
    }
    owners::products(&table, &text(CLIPPY)?).ok_or(Unjudged::Unregioned)
}

/// The job failed, `why`, said in `log`.
fn failed(log: &mut File, why: &str) -> Outcome {
    let why = format!("the products' refusals: {why}");
    let _ = writeln!(log, "  FAIL  {why}");
    Outcome::Failed(why)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use super::{BUILD, PLACES, arguments, place, run};
    use crate::process::Program;
    use crate::run::Outcome;

    /// `clippy.toml` holding the table's region, empty.
    const CLIPPY: &str = "doc-valid-idents = []\n# BEGIN ci/owners.tsv: written by `cargo xtask format` \
                          -- change the table, never these lines\n# END \
                          ci/owners.tsv\n";

    /// A table refusing one path in the product of one crate.
    const TABLE: &str = "method\tstd::fs::read\t-\tproduct of atomos-alpha\tresolved once\n";

    #[test]
    fn a_product_is_linted_without_its_tests_at_the_stage_s_levels() {
        assert_eq!(BUILD, format!("target/{PLACES}"));
        let crates = ["atomos-alpha".to_owned(), "atomos-beta".to_owned()];
        let place = place(Path::new("/t/clippy-refusals"), &crates);
        assert_eq!(
            place,
            Path::new("/t/clippy-refusals/atomos-alpha+atomos-beta")
        );
        assert_eq!(
            arguments(&crates, &place.join("build")).join(" "),
            "clippy --locked --all-features --no-deps --target-dir \
             /t/clippy-refusals/atomos-alpha+atomos-beta/build -p atomos-alpha -p atomos-beta -- \
             -D warnings -D clippy::pedantic -D clippy::disallowed_methods -D \
             clippy::disallowed_types -D clippy::disallowed_macros"
        );
    }

    /// Git asked in `root`.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// The log's text and how the job came out, `cargo` asked, over a
    /// repository whose index holds each of `files`, its configurations
    /// written below `run` in it; and the repository.
    fn ran(
        files: &[(&str, &str)],
        run_in: &str,
        cargo: &str,
    ) -> (String, Outcome, tempfile::TempDir) {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        git(root.path(), &["init", "--quiet"]);
        for (path, text) in files {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(&path, text).expect("written");
            git(root.path(), &["add", &path.to_string_lossy()]);
        }
        std::fs::write(root.path().join("a file"), "").expect("written");
        let log = root.path().join("log");
        let outcome = run(
            root.path(),
            &root.path().join(run_in),
            &Program::new(cargo),
            std::fs::File::create(&log).expect("the log"),
            &Arc::new(AtomicBool::new(false)),
        );
        (
            std::fs::read_to_string(&log).expect("the log"),
            outcome,
            root,
        )
    }

    /// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
    /// Each product is linted with the configuration the table generates
    /// for it, written into the place of its set of crates; a refusal fails
    /// the job.
    #[test]
    fn each_product_is_linted_with_its_configuration_and_a_refusal_fails_the_job() {
        let repository = [("ci/owners.tsv", TABLE), ("clippy.toml", CLIPPY)];
        let (said, outcome, root) = ran(&repository, "run", "/bin/true");
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(
            said,
            "        the product of atomos-alpha: refused nothing it calls\n"
        );
        let configuration =
            std::fs::read_to_string(root.path().join("run/atomos-alpha/clippy.toml"))
                .expect("written");
        assert!(
            configuration.contains("{ path = \"std::fs::read\", reason = \"resolved once\" }"),
            "{configuration}"
        );
        let (said, outcome, _) = ran(&repository, "run", "/bin/false");
        let why = "the products' refusals: the product of atomos-alpha calls or names what \
                   ci/owners.tsv refuses it, or fails the stage's levels: what Clippy said is \
                   above";
        assert_eq!(outcome, Outcome::Failed(why.to_owned()));
        assert_eq!(said, format!("  FAIL  {why}\n"));
    }

    /// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
    /// A table refusing no product's code judges nothing; every way the
    /// job cannot judge is a failure that says why.
    #[test]
    fn a_table_of_no_product_judges_nothing_and_what_cannot_be_judged_fails() {
        let (said, outcome, _) = ran(
            &[
                ("ci/owners.tsv", "method\ta::b\t-\teverywhere\twhy\n"),
                ("clippy.toml", CLIPPY),
            ],
            "run",
            "/bin/false",
        );
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(
            said,
            "        no crate's product is refused a path of its own\n"
        );
        let failed = |files: &[(&str, &str)], run_in: &str, cargo: &str| {
            let (said, outcome, _) = ran(files, run_in, cargo);
            let Outcome::Failed(why) = outcome else {
                panic!("failed: {outcome:?}");
            };
            assert_eq!(said, format!("  FAIL  {why}\n"));
            why
        };
        assert_eq!(
            failed(&[("clippy.toml", CLIPPY)], "run", "/bin/true"),
            "the products' refusals: ci/owners.tsv is not in the index"
        );
        assert_eq!(
            failed(
                &[("ci/owners.tsv", "a\tb\n"), ("clippy.toml", CLIPPY)],
                "run",
                "/bin/true"
            ),
            "the products' refusals: ci/owners.tsv:1: has no column `owners`: write it, a tab \
             before it; a row is five columns, a tab between each: kind, item, owners, resolves, \
             why -- and a double's debt, until:, row: and granted:, between resolves and why -- \
             the lint stage's rule of \u{a7}7a rule 17 says each such line"
        );
        assert_eq!(
            failed(
                &[
                    ("ci/owners.tsv", TABLE),
                    ("clippy.toml", "doc-valid-idents = []\n")
                ],
                "run",
                "/bin/true"
            ),
            "the products' refusals: clippy.toml holds no one region of the owner table's \
             entries: the lint stage's rule of \u{a7}7a rule 17 says where"
        );
        let unwritable = failed(
            &[("ci/owners.tsv", TABLE), ("clippy.toml", CLIPPY)],
            "a file",
            "/bin/true",
        );
        assert!(
            unwritable.starts_with(
                "the products' refusals: the configuration of atomos-alpha could not be written \
                 to "
            ),
            "{unwritable}"
        );
        // A directory whose Git is none git can read: no index.
        let bare = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(bare.path().join(".git"), "no repository\n").expect("written");
        let log = bare.path().join("log");
        let outcome = run(
            bare.path(),
            &bare.path().join("run"),
            &Program::new("/bin/true"),
            std::fs::File::create(&log).expect("the log"),
            &Arc::new(AtomicBool::new(false)),
        );
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with("the products' refusals: the index could not be read: ")),
            "{outcome:?}"
        );
        let unstarted = failed(
            &[("ci/owners.tsv", TABLE), ("clippy.toml", CLIPPY)],
            "run",
            "/nonexistent/cargo",
        );
        assert!(
            unstarted.starts_with(
                "the products' refusals: Clippy over the product of atomos-alpha could not be \
                 run: "
            ),
            "{unstarted}"
        );
    }
}
