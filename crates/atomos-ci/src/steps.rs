// SPDX-License-Identifier: Apache-2.0

//! The steps of a run ([`crate::plan::Step`]): what lies outside the tree
//! that the tests of more than one stage read, made once by a job of its
//! own before any stage that asks for it starts, whichever of them runs
//! first.
//!
//! - **The recipes** the acceptance tests' images are built from. A
//!   test's cache serves its recipes only (`crate::recipes`), so a stage
//!   that builds an image before anything has filled the store fails by
//!   its order alone: stage 3 on fb96b963 (2026-12-29), on a build machine
//!   whose stores were empty, failed in coverage's machines -- "the recipe
//!   the XDP ingress program (5985567e...) is not in the store of
//!   recipes, and this cache's recipes are served only" -- as only the
//!   effect stage, which runs after coverage, warmed it, and into the
//!   store beneath the target directory, where coverage's tests, built
//!   into a directory of their own, look beneath theirs. So the step
//!   builds the programs a release ships, `atomos` among them, as the
//!   effect stage builds them, and every example project's recipes into
//!   one store, which the driver names to every job ([`RECIPES`]) and
//!   every acceptance test takes, whatever directory it was built in.
//! - **The corpus** the parse-level gate reads in the release tier: every
//!   file of its gate laid in its store by `cargo xtask pdf-lab fill
//!   --gate parse`, which says how far it is as the files come and ends a
//!   download that stands still at the fetch scheduler's bound of silence,
//!   naming it; the gate reads what is laid and fetches nothing. A first
//!   run on an empty store fetched within the gate's own test for longer
//!   than its group may run (stage 3 of 0e1ce673f8 and of fb96b963).
//!
//! A step is the driver's own commands, each started with what it says
//! written to the job's log and held to a bound of its own.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::plan::{GIB, Step};
use crate::process::Program;
use crate::run::Outcome;
use crate::task::Within;

/// The variable the driver names the store of recipes in to every job
/// ([`places`]): what an acceptance test links its cache's recipes to.
pub const RECIPES: &str = "ATOMOS_CI_RECIPES";

/// The variable the driver names the store of the PDF corpus in to every
/// job ([`places`]): what the parse-level gate reads in the release tier.
pub const CORPUS: &str = "ATOMOS_CI_PDF_CORPUS";

/// What the corpus's step holds of memory at the most: an archive a
/// source names read whole, a SafeDocs ZIP of a gibibyte the largest
/// (`atomos_pdf_lab::store`), with a member of it, and the lab's program
/// built first in the product's debug profile.
pub const CORPUS_MEMORY: u64 = 4 * GIB;

/// How long laying the corpus may take: every file of the parse-level
/// gate fetched into an empty store -- 7,177 files, 3.2 GB, in 7 min 00 s
/// on atomos-build21 (2026-12-29), 9 min 06 s with the lab's program built
/// first -- and past it a download that stands
/// still for the scheduler's bound of silence, 42.5 min for a file of one
/// origin (`atomos_oci::fetch::Settings::silence`), which ends it, named,
/// before this bound would.
pub const CORPUS_WITHIN: Duration = Duration::from_hours(1);

/// How long the recipes' warming may take: each example project's
/// recipes are built side by side, each within the warming's own bound of
/// forty minutes (`crate::recipes`), and the store's entries written down
/// after.
pub const RECIPES_WITHIN: Duration = Duration::from_mins(45);

/// Where the recipes are built from: Debian's archive, asked over plain
/// HTTP as every build asks it (`crate::bench::archive`).
pub const ARCHIVE: &str = "http://deb.debian.org/debian/";

/// How long the archive may take to answer whether it is there: a head of
/// one page, which it gives in well under a second.
pub const ARCHIVE_WITHIN: Duration = Duration::from_secs(30);

/// What a step's failure says where the archive did not answer.
pub const ARCHIVE_UNREACHED: &str =
    "the recipes are built from Debian's archive, and it could not be reached";

/// A command of a step: a program -- the driver's own, unless it names
/// another -- handed these words, held to its bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The program it runs where not the driver's own.
    pub program: Option<PathBuf>,
    /// What the program is handed.
    pub words: Vec<OsString>,
    /// How long it may run.
    pub within: Duration,
    /// What its failure means, said before how it ended.
    pub failing: Option<&'static str>,
}

/// The places of the stores of the `planned` steps below the checkout at
/// `root`, by the variables the driver names them in to every job: a step
/// not planned names none, so that the effect stage, told no store of
/// recipes, warms them itself (`ci/legacy.sh`).
#[must_use]
pub fn places(root: &Path, planned: &[Step]) -> Vec<(String, String)> {
    planned
        .iter()
        .map(|step| match step {
            Step::Recipes => (RECIPES, recipes(root)),
            Step::Corpus => (CORPUS, temporary(root).join(CORPUS_STORE)),
        })
        .map(|(name, place)| (name.to_owned(), place.display().to_string()))
        .collect()
}

/// The store of the PDF corpus, in the target's `tmp/`.
const CORPUS_STORE: &str = "pdf-corpus";

/// The target directory's `tmp/` below the checkout at `root`, where the
/// effect stage warmed the recipes before this step and holds them after.
fn temporary(root: &Path) -> PathBuf {
    root.join("target").join("tmp")
}

/// The store of recipes below the checkout at `root`.
fn recipes(root: &Path) -> PathBuf {
    temporary(root).join(crate::recipes::SHARED)
}

/// The commands of `step` in the checkout at `root`, its time written down
/// in the run's `history` under the tier its times are `kept` under.
#[must_use]
pub fn commands(step: Step, root: &Path, (history, kept): (&Path, &str)) -> Vec<Command> {
    let target = root.join("target");
    let place = temporary(root);
    match step {
        Step::Recipes => vec![
            // The archive asked first: where it cannot be reached, the
            // step says so rather than how a build of it ended.
            Command {
                program: Some(PathBuf::from("curl")),
                words: words(
                    [
                        "--silent",
                        "--show-error",
                        "--head",
                        "--output",
                        "/dev/null",
                    ]
                    .map(OsStr::new),
                    [OsStr::new(ARCHIVE)],
                ),
                within: ARCHIVE_WITHIN,
                failing: Some(ARCHIVE_UNREACHED),
            },
            Command {
                program: None,
                words: words(
                    ["release", "programs", "--target-dir"].map(OsStr::new),
                    [target.as_os_str()],
                ),
                within: crate::release::programs::WITHIN,
                failing: None,
            },
            Command {
                program: None,
                words: words(
                    ["recipes", "warm"].map(OsStr::new),
                    [
                        target.join("release/atomos").as_os_str(),
                        root.join("examples").as_os_str(),
                        place.as_os_str(),
                        history.join("recipes.tsv").as_os_str(),
                        OsStr::new(kept),
                    ],
                ),
                within: RECIPES_WITHIN,
                failing: None,
            },
        ],
        Step::Corpus => vec![Command {
            program: None,
            words: words(
                ["pdf-lab", "fill", "--gate", "parse", "--into"].map(OsStr::new),
                [place.join(CORPUS_STORE).as_os_str()],
            ),
            within: CORPUS_WITHIN,
            failing: None,
        }],
    }
}

/// The words `named`, then `placed`, each owned.
fn words<const N: usize, const M: usize>(named: [&OsStr; N], placed: [&OsStr; M]) -> Vec<OsString> {
    named
        .into_iter()
        .chain(placed)
        .map(OsStr::to_owned)
        .collect()
}

/// `step` done in the checkout at `root`, as a job of the run `within`
/// says, what it did written to `log`: how it came out.
#[must_use]
pub fn run(step: Step, root: &Path, log: File, within: &Within) -> Outcome {
    let kept = std::env::var(crate::inputs::KEPT).unwrap_or_default();
    let commands = commands(step, root, (&within.history, &kept));
    ran(&within.driver, &commands, root, log)
}

/// Each of `commands` started in turn -- `driver`'s, unless it names its own
/// program -- in `root`, what it says written to `log`: passed where every
/// one ended with status 0; failed, naming the first that did not -- what
/// its failure means where it says, then how it ended -- or why it could
/// not run.
/// Each is handed the job's variables of the project's own as the job was
/// -- the tree the run gates among them, which the warming's time is kept
/// under.
#[must_use]
pub fn ran(driver: &Path, commands: &[Command], root: &Path, mut log: File) -> Outcome {
    for command in commands {
        let program = Program::new(command.program.as_deref().unwrap_or(driver))
            .args(&command.words)
            .current_dir(root)
            .with_the_caller_s_variables();
        let said = program.said();
        let _ = writeln!(log, "  {said}");
        let ended = program
            .start(&log, None)
            .and_then(|mut started| started.finished(command.within, None));
        match ended {
            Ok(exit) if exit.success() => {}
            Ok(exit) => {
                let ended = format!("{said} ended with status {}", exit.status());
                return Outcome::Failed(match command.failing {
                    Some(meaning) => format!("{meaning}: {ended}"),
                    None => ended,
                });
            }
            Err(error) => return Outcome::Failed(atomos_error::said(&error)),
        }
    }
    Outcome::Passed
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_testkit::timeout::Timeout;

    use super::{CORPUS, Command, RECIPES, commands, places, ran};
    use crate::plan::Step;
    use crate::run::Outcome;

    /// The words of `command`, as a person reads them.
    fn words(command: &Command) -> Vec<String> {
        command
            .words
            .iter()
            .map(|word| word.to_string_lossy().into_owned())
            .collect()
    }

    /// Verifies: REQ-CI-6176. Technique: equivalence partitioning by step.
    /// Oracle: specification -- the commands the effect stage ran before
    /// this step (the programs a release ships built, then `recipes warm`
    /// over the examples into the target's `tmp/`), the programs built
    /// before the recipes; the corpus's gate laid by the
    /// lab's own fill; each store below the checkout's target, where the
    /// driver names it to every job.
    #[test]
    fn each_step_is_the_driver_s_own_commands_into_the_places_it_names() {
        let root = Path::new("/checkout");
        let history = Path::new("/history");
        let recipes = commands(Step::Recipes, root, (history, "release"));
        assert_eq!(
            recipes.iter().map(words).collect::<Vec<_>>(),
            [
                vec![
                    "--silent",
                    "--show-error",
                    "--head",
                    "--output",
                    "/dev/null",
                    "http://deb.debian.org/debian/"
                ],
                vec!["release", "programs", "--target-dir", "/checkout/target"],
                vec![
                    "recipes",
                    "warm",
                    "/checkout/target/release/atomos",
                    "/checkout/examples",
                    "/checkout/target/tmp",
                    "/history/recipes.tsv",
                    "release"
                ],
            ]
        );
        // The archive asked by curl, the rest by the driver, and only the
        // archive's failure said for what it means.
        assert_eq!(
            recipes
                .iter()
                .map(|command| (command.program.as_deref(), command.within, command.failing))
                .collect::<Vec<_>>(),
            [
                (
                    Some(Path::new("curl")),
                    super::ARCHIVE_WITHIN,
                    Some(super::ARCHIVE_UNREACHED)
                ),
                (None, crate::release::programs::WITHIN, None),
                (None, super::RECIPES_WITHIN, None),
            ]
        );
        let corpus = commands(Step::Corpus, root, (history, "release"));
        assert_eq!(
            corpus.iter().map(words).collect::<Vec<_>>(),
            [vec![
                "pdf-lab",
                "fill",
                "--gate",
                "parse",
                "--into",
                "/checkout/target/tmp/pdf-corpus"
            ]]
        );
        assert_eq!(
            (
                corpus[0].program.as_deref(),
                corpus[0].within,
                corpus[0].failing
            ),
            (None, super::CORPUS_WITHIN, None)
        );
        // Each planned step's store named, and none of a step not planned.
        assert_eq!(places(root, &[]), []);
        assert_eq!(
            places(root, &[Step::Corpus]),
            [(
                CORPUS.to_owned(),
                "/checkout/target/tmp/pdf-corpus".to_owned()
            )]
        );
        assert_eq!(
            places(root, &[Step::Recipes, Step::Corpus]),
            [
                (
                    RECIPES.to_owned(),
                    "/checkout/target/tmp/acceptance-recipes".to_owned()
                ),
                (
                    CORPUS.to_owned(),
                    "/checkout/target/tmp/pdf-corpus".to_owned()
                ),
            ]
        );
        // The warming writes the store the tests are named, and nothing
        // else names it.
        assert_eq!(
            Path::new(&words(&recipes[2])[4]).join("acceptance-recipes"),
            Path::new(&places(root, &[Step::Recipes])[0].1)
        );
    }

    /// Verifies: REQ-CI-6176. Technique: equivalence partitioning by how a
    /// command ends (every one with status 0, one with another, one that
    /// cannot start) and by its program (the driver's, its own, with what
    /// its failure means). Oracle: specification -- a step passes where
    /// each of its commands did, in order, and fails at the first that did
    /// not, naming it -- the archive's failure as the archive not reached
    /// -- the commands after it never started.
    #[test]
    fn a_step_passes_where_each_command_did_and_fails_naming_the_first_that_did_not() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let driver = directory.path().join("driver");
        atomos_testkit::executable::write(
            &driver,
            "#!/bin/sh\necho \"asked $*\"\n[ \"$1\" = fail ] && exit 3\nexit 0\n",
            0o755,
        );
        let command = |word: &str| Command {
            program: None,
            words: vec![word.into()],
            within: Timeout::Answer.duration(),
            failing: None,
        };
        let run = |driver: &Path, commands: &[Command]| {
            let log = directory.path().join("log");
            let outcome = ran(
                driver,
                commands,
                directory.path(),
                std::fs::File::create(&log).expect("a log"),
            );
            (outcome, std::fs::read_to_string(&log).expect("the log"))
        };
        let (passed, said) = run(&driver, &[command("one"), command("two")]);
        assert_eq!(passed, Outcome::Passed);
        assert!(
            said.contains("asked one\n") && said.contains("asked two\n"),
            "{said}"
        );
        let (failed, said) = run(&driver, &[command("fail"), command("two")]);
        assert_eq!(
            failed,
            Outcome::Failed(format!("{} fail ended with status 3", driver.display()))
        );
        assert!(!said.contains("asked two"), "{said}");
        let absent = directory.path().join("no-driver");
        let (unstarted, _) = run(&absent, &[command("one")]);
        assert!(
            matches!(&unstarted, Outcome::Failed(why) if why.contains("no-driver")),
            "{unstarted:?}"
        );
        // A command of a program of its own runs that program, not the
        // driver; its failure says what it means before how it ended.
        let archive = directory.path().join("archive");
        atomos_testkit::executable::write(
            &archive,
            "#!/bin/sh\necho \"archive asked $*\"\n[ \"$1\" = gone ] && exit 7\nexit 0\n",
            0o755,
        );
        let asked = |word: &str| Command {
            program: Some(archive.clone()),
            failing: Some(super::ARCHIVE_UNREACHED),
            ..command(word)
        };
        let (passed, said) = run(&driver, &[asked("there"), command("two")]);
        assert_eq!(passed, Outcome::Passed);
        assert!(
            said.contains("archive asked there\n") && said.contains("asked two\n"),
            "{said}"
        );
        let (unreached, said) = run(&driver, &[asked("gone"), command("two")]);
        assert_eq!(
            unreached,
            Outcome::Failed(format!(
                "{}: {} gone ended with status 7",
                super::ARCHIVE_UNREACHED,
                archive.display()
            ))
        );
        assert!(!said.contains("asked two"), "{said}");
    }
}
