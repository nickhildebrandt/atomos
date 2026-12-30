// SPDX-License-Identifier: Apache-2.0

//! The `budgets` stage: every absolute performance budget judged where the
//! machine is the test's own (CONTRIBUTING §5d rule 45, roadmap M0.469).
//!
//! An absolute budget -- the code's cost held to a number of processor
//! time -- grows with what runs beside it on a shared machine, by a fifth to
//! nearly a half, which no count of the kernel's says (flakemends,
//! 2026-12-25). So every such budget is judged through the one judgement,
//! `atomos_testkit::budget::Absolute`, on the runs that had their core to
//! themselves; over its limit it is not judged on a shared machine, as
//! other cores' work slows even those (measurement 0427).
//! This stage is where it is judged strictly: the last of stage 3, run
//! alone on the release machine -- no job of its run beside it
//! ([`crate::plan::Need::alone`]) -- it runs the test of each absolute
//! budget of the one table of budgets, `ci/budgets.tsv` ([`LIST`]) -- each
//! row the judgement measures
//! ([`atomos_conformance::budgets::ABSOLUTE`]), its scope the test,
//! `test:<crate>/<target>/<test>` -- one program at a time, telling it that
//! the machine is reserved for it (`ATOMOS_RESERVED_MACHINE=1`), under
//! which too few runs alone fail the budget. It begins only once the
//! machine is quiet ([`quiet`]), and waits for that again before each
//! program; where the machine does not become quiet within
//! [`QUIET_WITHIN`], the stage is red, naming what ran.
//!
//! The whole step takes [`STEP`] at the most: each wait and each program is
//! bounded by what is left of it. A test it cannot run -- its program not
//! built, the test not listed, filtered away or ignored -- fails it: a
//! budget the stage did not judge is no budget judged.
//!
//! Each run keeps what became of every budget in the machine's history and
//! reads it back as it ends ([`record`]), so that the daily check finds a
//! day without a run of the step, or a budget no run has judged yet
//! (roadmap M0.503).

pub mod quiet;
pub mod record;

use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use atomos_conformance::Day;
use atomos_conformance::budgets::{self as table, Tested};

use self::record::{Judged, Judgement};
use crate::flakes::rounds::Unit;
use crate::flakes::{self, Built, Scope};
use crate::process::Program;
use crate::run::Outcome;
use crate::task::Within;

/// The table of budgets, whose absolute budgets the stage judges, from the
/// repository's root.
pub const LIST: &str = table::LIST;

/// The variable that tells a test the machine is reserved for it: the one
/// `atomos_testkit::budget::RESERVED_MACHINE` reads.
pub const RESERVED_MACHINE: &str = "ATOMOS_RESERVED_MACHINE";

/// The step's length at the most: its waits, its build -- warm, after the
/// stages before it -- and its programs.
pub const STEP: Duration = Duration::from_mins(20);

/// How long the stage waits for a quiet machine before it begins, at the
/// most: half the step.
pub const QUIET_WITHIN: Duration = Duration::from_mins(10);

/// Why the stage could not judge the budgets.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The table could not be read.
    #[error("{LIST} could not be read")]
    Unread(#[source] std::io::Error),
    /// A row is out of the table's form, by its line: no budget, of which
    /// the stage cannot tell whether it is an absolute one.
    #[error("{LIST}:{line}: {why}")]
    Unformed {
        /// Its line, from one; nought for the table as a whole.
        line: usize,
        /// What is wrong with it, said whole.
        why: String,
    },
    /// An absolute budget's scope names no test, by its line.
    #[error(
        "{LIST}:{line}: {id}: an absolute budget whose scope {scope} names no test: write \
         test:<crate>/<target>/<test>, the target as cargo names it"
    )]
    Untested {
        /// Its line, from one.
        line: usize,
        /// Its id.
        id: String,
        /// Its scope, as written.
        scope: String,
    },
    /// The machine was not quiet, or its time could not be measured.
    #[error(transparent)]
    Quiet(#[from] quiet::Error),
    /// The workspace's crates could not be read.
    #[error("the workspace's crates could not be read")]
    Workspace(#[source] flakes::Error),
    /// What a test program is handed could not be said.
    #[error("what a test program is handed")]
    Unplaced(#[from] crate::admission::Unplaced),
    /// cargo could not be run to its end.
    #[error("cargo could not build the budgets' test programs")]
    Cargo(#[source] atomos_syscall_process::supervision::Error),
    /// cargo ran, and the programs did not build.
    #[error("the budgets' test programs did not build (exit {0})")]
    Unbuilt(i32),
}

/// The tests of the absolute budgets of the table `text`, in their order:
/// each row's the judgement measures, by its crate, its target as cargo
/// names it and its name as its program lists it, as its scope writes them.
///
/// # Errors
///
/// The first row out of the table's form, or the first absolute budget
/// whose scope names no test, by its line.
pub fn read(text: &str) -> Result<Vec<Tested>, Error> {
    let mut rows = Vec::new();
    for row in table::read(text) {
        let budget = row.map_err(|wrong| Error::Unformed {
            line: wrong.line,
            why: wrong.why,
        })?;
        if !budget.is_absolute() {
            continue;
        }
        let Some(tested) = Tested::written(&budget.scope) else {
            return Err(Error::Untested {
                line: budget.line,
                id: budget.id,
                scope: budget.scope,
            });
        };
        rows.push(tested);
    }
    Ok(rows)
}

/// How a program's run of one test came out, by what it said: `None` where
/// it passed the test, having run it; otherwise why it failed.
#[must_use]
pub fn judged(
    row: &Tested,
    exit: atomos_syscall_process::supervision::Exit,
    output: &str,
) -> Option<String> {
    let summary = output
        .lines()
        .find(|line| line.starts_with("test result: "))
        .unwrap_or_default();
    let ran_one = summary.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;");
    if exit.success() && ran_one {
        return None;
    }
    Some(if exit.success() {
        format!(
            "{} {} {} was not judged: its program ran no such test, or ignored it ({})",
            row.krate,
            row.target,
            row.test,
            if summary.is_empty() {
                "it said no summary"
            } else {
                summary
            }
        )
    } else {
        format!(
            "{} {} {} failed (exit {})",
            row.krate,
            row.target,
            row.test,
            exit.status()
        )
    })
}

/// The job: the stage run in the repository at `root` as a job of the run
/// `within` says, what it does written to `log`, and what became of each
/// budget kept in the machine's history and read back ([`record`]).
#[must_use]
pub fn run(root: &Path, mut log: File, within: &Within) -> Outcome {
    let mut say = |line: &str| {
        let _ = writeln!(log, "{line}");
    };
    let began = Instant::now();
    let (outcome, budgets) = ran(
        root,
        &Program::cargo(),
        (began + STEP, crate::verdict::today()),
        &mut say,
        &mut quiet::measured,
        &mut built,
    );
    say(&format!(
        "the step took {} s of its {} s",
        began.elapsed().as_secs(),
        STEP.as_secs()
    ));
    let handed = |name: &str| crate::inputs::handed(std::env::var(name).ok());
    let (tier, tree) = (handed(crate::inputs::KEPT), handed(crate::inputs::TREE));
    let kept = record::Run {
        ended: SystemTime::now(),
        tier: &tier,
        tree: &tree,
        took: began.elapsed(),
        passed: outcome.succeeded(),
        budgets: &budgets,
    };
    record::concluded(
        root,
        &within.history.join(record::FILE),
        &kept,
        outcome,
        &mut say,
    )
}

/// What builds the workspace's test programs at a root by a cargo, within
/// what is left until its deadline, saying what it met: [`built`], or a
/// test's own.
type Build<'a> =
    dyn FnMut(&Path, &Program, Instant, &mut dyn FnMut(&str)) -> Result<Built, Error> + 'a;

/// What measures a window of the machine's time, from the kernel's files
/// at a path, over a span: [`quiet::measured`], or a test's own.
type Measure<'a> = dyn FnMut(&Path, Duration) -> Result<quiet::Window, quiet::Error> + 'a;

/// [`run`]'s work on `today`, each line said to `say`, ended by `until`,
/// the machine's windows of [`quiet::WINDOW`] measured by `measure` from
/// [`quiet::PROC`] and the programs built by `build` with `cargo`: how the
/// step came out, and what became of each absolute budget of the table, in
/// its order -- none where the table could not be read. A decided trade of
/// the table past its last day fails it too ([`table::lapsed`]), said
/// before anything runs and joined to the outcome however the step ends --
/// a machine never quiet or a build failed among them, so that no fault met
/// later hides it: the release tier holds no trade beyond the day it was
/// decided until (02-releasepointer's condition (i)).
fn ran(
    root: &Path,
    cargo: &Program,
    (until, today): (Instant, Day),
    say: &mut dyn FnMut(&str),
    measure: &mut Measure<'_>,
    build: &mut Build<'_>,
) -> (Outcome, Vec<Judgement>) {
    let (rows, lapsed) = match std::fs::read_to_string(root.join(LIST))
        .map_err(Error::Unread)
        .and_then(|text| Ok((read(&text)?, table::lapsed(&text, today))))
    {
        Ok(read) => read,
        Err(error) => {
            return (
                judged_all(Vec::new(), vec![atomos_error::said(&error)], say),
                Vec::new(),
            );
        }
    };
    // A fault that ends the step early fails it beside the cells past their
    // day, never in their place.
    let failed = |say: &mut dyn FnMut(&str), error: &Error| {
        judged_all(lapsed.clone(), vec![atomos_error::said(error)], say)
    };
    for why in &lapsed {
        say(&format!("  FAIL  budgets: {why}"));
    }
    // Each budget not run until its program ran.
    let mut budgets: Vec<Judgement> = rows.iter().map(Judgement::unjudged).collect();
    if rows.is_empty() {
        say(&format!(
            "{LIST} names no absolute budget: nothing to judge"
        ));
        return (judged_all(lapsed, Vec::new(), say), budgets);
    }
    let mut window = || measure(Path::new(quiet::PROC), quiet::WINDOW);
    // The machine quiet before anything of the stage's own runs.
    let first = Instant::now() + QUIET_WITHIN;
    if let Err(error) = quiet::waited(first.min(until), say, &mut window) {
        return (failed(say, &error.into()), budgets);
    }
    let Built {
        units,
        linked,
        told,
    } = match build(root, cargo, until, say) {
        Ok(made) => made,
        Err(error) => return (failed(say, &error), budgets),
    };
    let placed = match crate::admission::placed(root, &linked, &|name| std::env::var_os(name)) {
        Ok(placed) => placed,
        Err(error) => return (failed(say, &error.into()), budgets),
    };
    let mut failures = Vec::new();
    let mut unquiet = None;
    for (row, budget) in rows.iter().zip(&mut budgets) {
        let Some(unit) = units
            .iter()
            .find(|unit| unit.krate == row.krate && unit.target == row.target)
        else {
            failures.push(format!(
                "{} {} is no test program cargo built: {LIST} names {}",
                row.krate, row.target, row.test
            ));
            continue;
        };
        if Instant::now() >= until {
            failures.push(format!(
                "{} {} {} was not run: the step's {} s ran out before it",
                row.krate,
                row.target,
                row.test,
                STEP.as_secs()
            ));
            continue;
        }
        if let Err(error) = quiet::waited(until, say, &mut window) {
            unquiet = Some(error);
            break;
        }
        let (judgement, failure) = tried(row, &alone(unit, &row.test, &placed, &told), until, say);
        *budget = judgement;
        failures.extend(failure);
    }
    if let Some(error) = unquiet {
        return (failed(say, &error.into()), budgets);
    }
    if failures.is_empty() {
        say(&format!(
            "every absolute budget of {LIST} judged on a machine reserved for it: {}",
            rows.len()
        ));
    }
    (judged_all(lapsed, failures, say), budgets)
}

/// The stage's outcome: the cells past their day, `lapsed`, said as the
/// table was read, and the budgets' `failures`, said here; passed where
/// there are neither.
fn judged_all(lapsed: Vec<String>, failures: Vec<String>, say: &mut dyn FnMut(&str)) -> Outcome {
    for why in &failures {
        say(&format!("  FAIL  budgets: {why}"));
    }
    let every: Vec<String> = lapsed.into_iter().chain(failures).collect();
    if every.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed(format!("budgets: {}", every.join("; ")))
    }
}

/// The test of the absolute budget `row` run by `program`, its test
/// program started by itself and told the machine is reserved for it
/// ([`alone`]), within what is left until `until`, what it said said to
/// `say`: what became of the budget, and why it failed the stage where it
/// did.
fn tried(
    row: &Tested,
    program: &Program,
    until: Instant,
    say: &mut dyn FnMut(&str),
) -> (Judgement, Option<String>) {
    let started = Instant::now();
    let said = program.output(until.saturating_duration_since(Instant::now()));
    let said = match said {
        Ok(said) => said,
        Err(error) => return (Judgement::unjudged(row), Some(atomos_error::said(&error))),
    };
    let output = String::from_utf8_lossy(&said.output);
    say(&format!(
        "== {} {} {} on a machine reserved for it, {} s",
        row.krate,
        row.target,
        row.test,
        started.elapsed().as_secs()
    ));
    for line in output
        .lines()
        .chain(String::from_utf8_lossy(&said.errors).lines())
    {
        say(&format!("    {line}"));
    }
    let failure = judged(row, said.exit, &output);
    let outcome = match (&failure, said.exit.success()) {
        (None, _) => Judged::Kept,
        (Some(_), true) => Judged::Unjudged,
        (Some(_), false) => Judged::Failed,
    };
    let judgement = Judgement {
        tested: row.clone(),
        judged: outcome,
        took: started.elapsed(),
    };
    (judgement, failure)
}

/// The test `test` of `unit`'s program, to run alone on a machine
/// reserved for it, started as every test program the driver starts
/// itself is started ([`crate::admission::as_cargo_runs`]).
fn alone(
    unit: &Unit,
    test: &str,
    placed: &[(&'static str, std::ffi::OsString)],
    told: &crate::admission::Told,
) -> Program {
    crate::admission::as_cargo_runs(
        Program::new(&unit.program)
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(RESERVED_MACHINE, "1"),
        &unit.directory,
        placed,
        told,
    )
}

/// The test programs of the workspace at `root`, built by `cargo` as the
/// flakes stage of the same tier built them before -- every crate's, so
/// that cargo resolves the same features and finds them built -- within
/// what is left until `until`, the directories cargo would put on their
/// loader's path ([`crate::admission::library_path`]) of the target
/// directory the flakes stage builds into ([`flakes::target`]), its test
/// profile's, and what cargo would tell each of its package
/// ([`crate::admission::told`]).
///
/// # Errors
///
/// Why they could not be built, or the toolchain or the workspace's
/// packages could not be asked.
fn built(
    root: &Path,
    cargo: &Program,
    until: Instant,
    say: &mut dyn FnMut(&str),
) -> Result<Built, Error> {
    let workspace = flakes::workspace(root).map_err(Error::Workspace)?;
    let built = cargo
        .clone()
        .arg("test")
        .args(flakes::selection(root, &Scope::Every, &workspace))
        .args(["--no-run", "--message-format=json"])
        .current_dir(root)
        .output(until.saturating_duration_since(Instant::now()))
        .map_err(Error::Cargo)?;
    if !built.exit.success() {
        say(&String::from_utf8_lossy(&built.errors));
        return Err(Error::Unbuilt(built.exit.status()));
    }
    let messages = String::from_utf8_lossy(&built.output);
    let profile = flakes::target(root).join(flakes::PROFILE);
    Ok(Built {
        units: flakes::units(&messages),
        linked: crate::admission::library_path(
            &crate::admission::linked(&messages, &profile),
            Some(&profile),
            &crate::admission::toolchain(root)?,
        ),
        told: crate::admission::told(root, cargo, &crate::admission::scripts(&messages))?,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Instant;

    use atomos_syscall_process::supervision::Exit;
    use atomos_testkit::timeout::Timeout;

    use super::quiet::{self, Window};
    use super::record::{Judged, Judgement};
    use super::{Error, LIST, RESERVED_MACHINE, Tested, judged, ran, read};
    use crate::flakes::Built;
    use crate::flakes::rounds::Unit;
    use crate::model::Tier;
    use crate::process::Program;
    use crate::run::Outcome;
    use crate::task::Within;

    fn row() -> Tested {
        Tested {
            krate: "atomos-a".to_owned(),
            target: "test/speed".to_owned(),
            test: "the_work_keeps_its_budget".to_owned(),
        }
    }

    /// The day the cases run on.
    fn today() -> atomos_conformance::Day {
        atomos_conformance::Day::written("2027-01-12").expect("a day")
    }

    /// The table of budgets, its head and `rows`.
    fn table(rows: &str) -> String {
        format!(
            "# The budgets.\n# kind: data\n# columns:\t{}\n{rows}",
            atomos_conformance::budgets::COLUMNS.join("\t")
        )
    }

    /// A row of the table: `id`, a cpu gate of the instrument `instrument`
    /// over the scope `scope`.
    fn budget(id: &str, scope: &str, instrument: &str) -> String {
        format!(
            "{id}\tthe work's processor time\tprocessor-seconds\t{scope}\tcpu-gate\t<= 0.01\t\
             the runs alone on their core\t{instrument}\t0427\tSTD-PERF-03\t\
             crates/atomos-testkit/src/budget/mod.rs::fails\tten ms\n"
        )
    }

    /// An absolute budget's row, `id`, of the test `test`,
    /// `<crate>/<target>/<test>`.
    pub(super) fn absolute(id: &str, test: &str) -> String {
        budget(
            id,
            &format!("test:{test}"),
            atomos_conformance::budgets::ABSOLUTE,
        )
    }

    /// Verifies: REQ-CI-6086. Technique: partition (an absolute budget's
    /// row, a row of another instrument, a row out of the table's form, an
    /// absolute budget whose scope names no test). Oracle: specification --
    /// the table's form, an absolute budget a row the judgement measures,
    /// scoped to its test.
    #[test]
    fn the_absolute_budgets_are_read_from_the_table_each_naming_its_test() {
        let read = |text: &str| read(text).map_err(|error| atomos_error::said(&error));
        let other = budget(
            "stage-one",
            "stage:commit",
            "crates/atomos-ci/src/times.rs::said",
        );
        assert_eq!(
            read(&table(&format!(
                "{other}{}",
                absolute("work", "atomos-a/test/speed/the_work_keeps_its_budget")
            ))),
            Ok(vec![row()])
        );
        assert_eq!(read(&table(&other)), Ok(Vec::new()));
        let unformed = read(&table(
            &absolute("work", "atomos-a/test/speed/the_work").replace("cpu-gate", "gate"),
        ));
        assert!(
            unformed
                .as_ref()
                .is_err_and(|why| why.starts_with("ci/budgets.tsv:4: work: `gate` is no class")),
            "{unformed:?}"
        );
        assert_eq!(
            read(&table(&absolute("work", "atomos-a/test/speed"))),
            Err(
                "ci/budgets.tsv:4: work: an absolute budget whose scope test:atomos-a/test/speed \
                 names no test: write test:<crate>/<target>/<test>, the target as cargo names it"
                    .to_owned()
            )
        );
        // The repository's own table is in its form, and holds absolute
        // budgets.
        let text =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/budgets.tsv"))
                .expect("the table read");
        assert!(read(&text).is_ok_and(|rows| !rows.is_empty()));
    }

    /// Verifies: REQ-CI-6086. Technique: partition (passed having run the
    /// test, passed having run none, ignored it, failed). Oracle:
    /// specification -- libtest's summary: a budget the program did not
    /// run is no budget judged.
    #[test]
    fn a_test_is_judged_only_where_its_program_ran_it_and_it_passed() {
        let passed = "running 1 test\ntest the_work ... ok\n\ntest result: ok. 1 passed; 0 \
                      failed; 0 ignored; 0 measured; 9 filtered out; finished in 1.20s\n";
        assert_eq!(judged(&row(), Exit::Code(0), passed), None);
        let none = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 10 filtered out";
        assert_eq!(
            judged(&row(), Exit::Code(0), none),
            Some(format!(
                "atomos-a test/speed the_work_keeps_its_budget was not judged: its program ran \
                 no such test, or ignored it ({none})"
            ))
        );
        let ignored = "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured";
        assert!(judged(&row(), Exit::Code(0), ignored).is_some());
        assert_eq!(
            judged(&row(), Exit::Code(0), ""),
            Some(
                "atomos-a test/speed the_work_keeps_its_budget was not judged: its program ran \
                 no such test, or ignored it (it said no summary)"
                    .to_owned()
            )
        );
        assert_eq!(
            judged(
                &row(),
                Exit::Code(101),
                "test result: FAILED. 0 passed; 1 failed"
            ),
            Some("atomos-a test/speed the_work_keeps_its_budget failed (exit 101)".to_owned())
        );
        assert_eq!(
            judged(&row(), Exit::Signal(9), passed),
            Some("atomos-a test/speed the_work_keeps_its_budget failed (exit 137)".to_owned())
        );
    }

    fn busy() -> Window {
        Window {
            busy: 500,
            busiest: vec![(40, "rustc".to_owned(), 900)],
            most: quiet::MOST_BUSY,
        }
    }

    fn quiet() -> Window {
        Window {
            busy: 2,
            busiest: Vec::new(),
            most: quiet::MOST_BUSY,
        }
    }

    /// A build of no program: the stage's machine waits are what is asked.
    fn unbuilt(_: &Path, _: &Program, _: Instant, _: &mut dyn FnMut(&str)) -> Result<Built, Error> {
        Err(Error::Unbuilt(7))
    }

    /// A build of `units` whose scripts named no directory to the linker.
    fn built(units: &[Unit]) -> Built {
        Built {
            units: units.to_vec(),
            linked: Vec::new(),
            told: crate::admission::Told::new(),
        }
    }

    /// What became of each of `budgets`.
    fn outcomes(budgets: &[Judgement]) -> Vec<Judged> {
        budgets.iter().map(|budget| budget.judged).collect()
    }

    /// The table at `root`, its rows `rows`.
    pub(super) fn listed(root: &Path, rows: &str) {
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(root.join(LIST), table(rows)).expect("written");
    }

    /// Verifies: REQ-CI-6086. Technique: boundary values of a cell's last
    /// day -- the day of the run, the day before -- on a table of no
    /// absolute budget, and on one whose budget passes. Oracle: the study
    /// qualityconcept §7.2 item 3 and 02-releasepointer's condition (i):
    /// the release tier holds no decided trade past its day, and says it
    /// with its row before anything runs.
    #[test]
    fn a_decided_trade_past_its_day_fails_the_release_tier_s_stage() {
        let root = tempfile::tempdir().expect("a directory");
        let far = Instant::now() + Timeout::Answer.duration();
        let stage = |until: &str| {
            budget(
                "stage-one",
                "stage:commit",
                "crates/atomos-ci/src/times.rs::said",
            )
            .replace(
                "\tten ms\n",
                &format!("\taccepted: <= 0.02 by Q-900 for M0.213 until {until}\tten ms\n"),
            )
        };
        // The machine quiet, asked only where an absolute budget runs.
        let mut quietly = |_: &Path, _: std::time::Duration| Ok::<_, quiet::Error>(quiet());
        listed(root.path(), &stage("2027-01-12"));
        let mut said = Vec::new();
        let (within, _) = ran(
            root.path(),
            &Program::cargo(),
            (far, today()),
            &mut |line| said.push(line.to_owned()),
            &mut quietly,
            &mut unbuilt,
        );
        assert_eq!(within, Outcome::Passed, "{said:#?}");
        listed(root.path(), &stage("2027-01-11"));
        let lapse = format!(
            "ci/budgets.tsv:4: stage-one: its cell, accepted: <= 0.02 by Q-900 for M0.213 until \
             2027-01-11, is past its last day, it is 2027-01-12: {}",
            atomos_conformance::budgets::RENEWED
        );
        let mut said = Vec::new();
        let (lapsed, _) = ran(
            root.path(),
            &Program::cargo(),
            (far, today()),
            &mut |line| said.push(line.to_owned()),
            &mut quietly,
            &mut unbuilt,
        );
        assert_eq!(lapsed, Outcome::Failed(format!("budgets: {lapse}")));
        assert_eq!(said[0], format!("  FAIL  budgets: {lapse}"));
        // Beside an absolute budget judged, the lapse is said first and
        // fails the stage with it.
        let own = std::env::current_exe().expect("this test's program");
        let units = vec![Unit {
            program: own,
            directory: root.path().to_owned(),
            krate: "atomos-ci".to_owned(),
            target: "lib/atomos_ci".to_owned(),
            tests: None,
        }];
        let stand_in = "budgets::tests::a_budget_the_stage_runs_is_told_the_machine_is_reserved";
        listed(
            root.path(),
            &format!(
                "{}{}",
                stage("2027-01-11"),
                absolute("stand-in", &format!("atomos-ci/lib/atomos_ci/{stand_in}"))
            ),
        );
        let mut said = Vec::new();
        let (both, judged) = ran(
            root.path(),
            &Program::cargo(),
            (far, today()),
            &mut |line| said.push(line.to_owned()),
            &mut quietly,
            &mut |_, _, _, _| Ok(built(&units)),
        );
        assert_eq!(
            both,
            Outcome::Failed(format!("budgets: {lapse}")),
            "{said:#?}"
        );
        assert_eq!(outcomes(&judged), [Judged::Kept]);
        assert!(
            said.iter()
                .any(|line| line.starts_with("every absolute budget of ci/budgets.tsv judged")),
            "{said:#?}"
        );
    }

    /// Verifies: REQ-CI-6086. Technique: fault injection -- a step ended
    /// early, its machine never quiet, its programs not built -- with a
    /// cell past its last day. Oracle: acceptedlist's review, finding 6:
    /// the lapse fails the stage beside the fault, never in its place.
    #[test]
    fn a_lapse_fails_the_stage_beside_a_fault_that_ends_it_early() {
        let root = tempfile::tempdir().expect("a directory");
        let far = Instant::now() + Timeout::Answer.duration();
        listed(
            root.path(),
            &format!(
                "{}{}",
                budget(
                    "stage-one",
                    "stage:commit",
                    "crates/atomos-ci/src/times.rs::said",
                )
                .replace(
                    "\tten ms\n",
                    "\taccepted: <= 0.02 by Q-900 for M0.213 until 2027-01-11\tten ms\n",
                ),
                absolute("work", "atomos-a/test/speed/the_work")
            ),
        );
        let lapse = format!(
            "ci/budgets.tsv:4: stage-one: its cell, accepted: <= 0.02 by Q-900 for M0.213 until \
             2027-01-11, is past its last day, it is 2027-01-12: {}",
            atomos_conformance::budgets::RENEWED
        );
        let busy_machine = ran(
            root.path(),
            &Program::cargo(),
            (Instant::now(), today()),
            &mut |_| {},
            &mut |_, _| Ok(busy()),
            &mut unbuilt,
        )
        .0;
        assert!(
            matches!(&busy_machine, Outcome::Failed(why) if why.starts_with(&format!("budgets: {lapse}; the machine was not quiet within"))),
            "{busy_machine:?}"
        );
        let unbuilt_programs = ran(
            root.path(),
            &Program::cargo(),
            (far, today()),
            &mut |_| {},
            &mut |_, _| Ok(quiet()),
            &mut unbuilt,
        )
        .0;
        assert_eq!(
            unbuilt_programs,
            Outcome::Failed(format!(
                "budgets: {lapse}; {}",
                atomos_error::said(&Error::Unbuilt(7))
            ))
        );
    }

    /// Verifies: REQ-CI-6086, REQ-CI-6141. Technique: partition (a table
    /// that cannot be read). Oracle: specification -- the job fails naming
    /// the table, and keeps its run all the same, the step's own row
    /// failed and no budget's.
    #[test]
    fn a_run_whose_table_cannot_be_read_fails_and_is_kept() {
        let root = tempfile::tempdir().expect("a directory");
        let within = Within {
            tier: Tier::Release,
            strict: false,
            run: root.path().join("run"),
            history: root.path().join("history"),
            driver: root.path().join("driver"),
            base: None,
            handed: crate::base::Handed::default(),
            cores: None,
            record: None,
            built_only: false,
        };
        let unread = super::run(root.path(), tempfile::tempfile().expect("a log"), &within);
        assert!(
            matches!(&unread, Outcome::Failed(why) if why.starts_with("budgets: ci/budgets.tsv could not be read")),
            "{unread:?}"
        );
        let kept = crate::history::read_file(&within.history.join(super::record::FILE))
            .expect("the record read")
            .kept;
        assert_eq!(
            kept.iter()
                .map(|row| (row.name.as_str(), row.result.as_str()))
                .collect::<Vec<_>>(),
            [("budgets", "failed")]
        );
    }

    /// Verifies: REQ-CI-6086. Technique: partition (a table of no absolute
    /// budget, a machine that never becomes quiet, one whose time cannot be
    /// read, programs that do not build, a scope that names no test).
    /// Oracle: specification -- the stage begins only on a quiet machine
    /// and is red, naming what ran, where none comes.
    #[test]
    fn the_stage_begins_only_on_a_quiet_machine_and_is_red_naming_what_ran() {
        let root = tempfile::tempdir().expect("a directory");
        let far = Instant::now() + Timeout::Answer.duration();
        listed(
            root.path(),
            &budget(
                "stage-one",
                "stage:commit",
                "crates/atomos-ci/src/times.rs::said",
            ),
        );
        assert_eq!(
            ran(
                root.path(),
                &Program::cargo(),
                (far, today()),
                &mut |_| {},
                &mut |_, _| Ok(busy()),
                &mut unbuilt
            ),
            (Outcome::Passed, Vec::new())
        );
        listed(
            root.path(),
            &absolute("work", "atomos-a/test/speed/the_work"),
        );
        let mut said = Vec::new();
        let (busy_machine, budgets) = ran(
            root.path(),
            &Program::cargo(),
            (Instant::now(), today()),
            &mut |line| said.push(line.to_owned()),
            &mut |_, _| Ok(busy()),
            &mut unbuilt,
        );
        assert_eq!(
            budgets,
            [Judgement::unjudged(&Tested {
                test: "the_work".to_owned(),
                ..row()
            })]
        );
        assert!(
            matches!(&busy_machine, Outcome::Failed(why) if why.starts_with("budgets: the machine was not quiet within") && why.ends_with("the busiest: rustc (40) 900 ticks")),
            "{busy_machine:?}"
        );
        assert!(
            said.iter()
                .any(|line| line.starts_with("  FAIL  budgets: the machine"))
        );
        assert_eq!(
            ran(
                root.path(),
                &Program::cargo(),
                (far, today()),
                &mut |_| {},
                &mut |_, _| {
                    Err(quiet::Error::Unformed {
                        path: "/proc/stat".into(),
                    })
                },
                &mut unbuilt
            )
            .0,
            Outcome::Failed("budgets: /proc/stat's first line is not of its form".to_owned())
        );
        assert_eq!(
            ran(
                root.path(),
                &Program::cargo(),
                (far, today()),
                &mut |_| {},
                &mut |_, _| Ok(quiet()),
                &mut unbuilt
            )
            .0,
            Outcome::Failed(
                "budgets: the budgets' test programs did not build (exit 7)".to_owned()
            )
        );
        listed(root.path(), &absolute("work", "atomos-a/test/speed"));
        assert!(matches!(
            ran(root.path(), &Program::cargo(), (far, today()), &mut |_| {}, &mut |_, _| Ok(quiet()), &mut unbuilt),
            (Outcome::Failed(why), budgets) if why.contains("an absolute budget whose scope") && budgets.is_empty()
        ));
    }

    /// The test the stage's own test hands it as a budget: it passes where
    /// the stage said the machine is reserved for it, and its
    /// [`RESERVED_MACHINE`] is the variable the judgement reads.
    #[test]
    fn a_budget_the_stage_runs_is_told_the_machine_is_reserved() {
        assert_eq!(RESERVED_MACHINE, atomos_testkit::budget::RESERVED_MACHINE);
        let said = std::env::var_os(RESERVED_MACHINE);
        println!("{RESERVED_MACHINE} said {said:?}");
    }

    /// Verifies: REQ-CI-6086. Technique: partition (a test its program ran
    /// and passed with the machine said reserved, one of no program built,
    /// one its program does not have, one that failed, a program that
    /// cannot start, a machine busy before a program). Oracle:
    /// specification -- one program at a time, each on a quiet machine,
    /// every test it cannot judge a failure.
    #[test]
    fn each_budget_runs_alone_on_a_quiet_machine_and_one_not_judged_fails_the_stage() {
        let root = tempfile::tempdir().expect("a directory");
        let far = Instant::now() + Timeout::Start.duration();
        let own = std::env::current_exe().expect("this test's program");
        let unit = |program: &Path, target: &str| Unit {
            program: program.to_owned(),
            directory: root.path().to_owned(),
            krate: "atomos-ci".to_owned(),
            target: target.to_owned(),
            tests: None,
        };
        let units = vec![
            unit(&own, "lib/atomos_ci"),
            unit(Path::new("/bin/false"), "test/false"),
            unit(&root.path().join("gone"), "test/gone"),
        ];
        let stand_in = "budgets::tests::a_budget_the_stage_runs_is_told_the_machine_is_reserved";
        listed(
            root.path(),
            &absolute("stand-in", &format!("atomos-ci/lib/atomos_ci/{stand_in}")),
        );
        let mut said = Vec::new();
        let mut windows = 0;
        let (passed, budgets) = ran(
            root.path(),
            &Program::cargo(),
            (far, today()),
            &mut |line| said.push(line.to_owned()),
            &mut |_, _| {
                windows += 1;
                Ok(quiet())
            },
            &mut |_, _, _, _| Ok(built(&units)),
        );
        assert_eq!(passed, Outcome::Passed, "{said:#?}");
        assert_eq!(outcomes(&budgets), [Judged::Kept]);
        assert_eq!(windows, 2, "quiet before the stage and before its program");
        assert!(said.iter().any(|line| line.starts_with(&format!(
            "== atomos-ci lib/atomos_ci {stand_in} on a machine reserved for it"
        ))));
        assert!(
            said.iter()
                .any(|line| line.contains("1 passed; 0 failed; 0 ignored;"))
        );
        assert!(
            said.iter()
                .any(|line| line.contains(&format!("{RESERVED_MACHINE} said Some(\"1\")"))),
            "{said:#?}"
        );
        listed(
            root.path(),
            &[
                absolute("false", "atomos-ci/test/false/the_work"),
                absolute("gone", "atomos-ci/test/gone/the_work"),
                absolute("none", "atomos-ci/test/none/the_work"),
                absolute("unlisted", "atomos-ci/lib/atomos_ci/no_such_test"),
            ]
            .concat(),
        );
        let mut said = Vec::new();
        let (failed, budgets) = ran(
            root.path(),
            &Program::cargo(),
            (far, today()),
            &mut |line| said.push(line.to_owned()),
            &mut |_, _| Ok(quiet()),
            &mut |_, _, _, _| Ok(built(&units)),
        );
        // The program that failed its test judged it, or failed before its
        // judgement; the others ran none.
        let none = Judged::Unjudged;
        assert_eq!(outcomes(&budgets), [Judged::Failed, none, none, none]);
        let Outcome::Failed(why) = failed else {
            panic!("passed: {said:#?}");
        };
        let failures: Vec<&str> = said
            .iter()
            .filter_map(|line| line.strip_prefix("  FAIL  budgets: "))
            .collect();
        assert_eq!(failures.len(), 4, "{said:#?}");
        assert_eq!(why, format!("budgets: {}", failures.join("; ")));
        assert_eq!(failures[0], "atomos-ci test/false the_work failed (exit 1)");
        assert!(failures[1].contains("could not be started"), "{why}");
        assert_eq!(
            failures[2],
            "atomos-ci test/none is no test program cargo built: ci/budgets.tsv names the_work"
        );
        assert!(failures[3].starts_with(
            "atomos-ci lib/atomos_ci no_such_test was not judged: its program ran no such test"
        ));
    }

    /// Verifies: REQ-CI-6086. Technique: boundary (a machine busy past the
    /// step's end, a step at its end before a program). Oracle:
    /// specification -- the step fails naming what ran, and runs no
    /// program past its end.
    #[test]
    fn a_budget_left_no_quiet_machine_or_no_time_fails_the_stage() {
        let root = tempfile::tempdir().expect("a directory");
        let units = vec![Unit {
            program: Path::new("/bin/false").to_owned(),
            directory: root.path().to_owned(),
            krate: "atomos-ci".to_owned(),
            target: "test/false".to_owned(),
            tests: None,
        }];
        listed(
            root.path(),
            &absolute("false", "atomos-ci/test/false/the_work"),
        );
        let mut windows = 0;
        let (busy_later, budgets) = ran(
            root.path(),
            &Program::cargo(),
            (Instant::now() + super::quiet::WINDOW / 2, today()),
            &mut |_| {},
            &mut |_, _| {
                windows += 1;
                Ok(if windows == 1 { quiet() } else { busy() })
            },
            &mut |_, _, _, _| Ok(built(&units)),
        );
        assert_eq!(budgets[0].judged, Judged::Unjudged);
        assert!(
            matches!(&busy_later, Outcome::Failed(why) if why.starts_with("budgets: the machine was not quiet")),
            "{busy_later:?}"
        );
        let (ran_out, budgets) = ran(
            root.path(),
            &Program::cargo(),
            (Instant::now(), today()),
            &mut |_| {},
            &mut |_, _| Ok(quiet()),
            &mut |_, _, _, _| Ok(built(&units)),
        );
        assert_eq!(budgets[0].judged, Judged::Unjudged);
        assert_eq!(
            ran_out,
            Outcome::Failed(
                "budgets: atomos-ci test/false the_work was not run: the step's 1200 s ran out \
                 before it"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-CI-6086. Technique: partition (a workspace whose test
    /// builds, one whose test does not, a directory of no workspace).
    /// Oracle: the test programs cargo says it built.
    #[test]
    fn the_budgets_programs_are_built_as_the_stages_before_built_them() {
        let root = tempfile::tempdir().expect("a directory");
        let target = tempfile::tempdir().expect("a directory");
        let cargo = Program::cargo().env("CARGO_TARGET_DIR", target.path());
        let far = Instant::now() + Timeout::Build.duration();
        assert!(
            super::built(root.path(), &cargo, far, &mut |_| {}).is_err(),
            "no workspace"
        );
        let crate_root = root.path().join("crates/atomos-a");
        std::fs::create_dir_all(crate_root.join("tests")).expect("made");
        std::fs::create_dir_all(crate_root.join("src")).expect("made");
        std::fs::write(crate_root.join("src/lib.rs"), "").expect("written");
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/atomos-a\"]\nresolver = \"2\"\n",
        )
        .expect("written");
        std::fs::write(
            root.path().join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"atomos-a\"\nversion = \"0.1.0\"\n",
        )
        .expect("written");
        std::fs::write(
            crate_root.join("Cargo.toml"),
            "[package]\nname = \"atomos-a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("written");
        std::fs::write(
            crate_root.join("tests/speed.rs"),
            "#[test]\nfn the_work() {}\n",
        )
        .expect("written");
        let units = super::built(root.path(), &cargo, far, &mut |_| {})
            .expect("built")
            .units;
        let mut built: Vec<(&str, &str)> = units
            .iter()
            .map(|unit| (unit.krate.as_str(), unit.target.as_str()))
            .collect();
        built.sort_unstable();
        assert_eq!(
            built,
            [("atomos-a", "lib/atomos_a"), ("atomos-a", "test/speed")]
        );
        std::fs::write(crate_root.join("tests/speed.rs"), "fn broken(\n").expect("written");
        let mut said = Vec::new();
        let unbuilt = super::built(root.path(), &cargo, far, &mut |line| {
            said.push(line.to_owned());
        });
        assert!(matches!(unbuilt, Err(super::Error::Unbuilt(_))), "{said:?}");
        assert!(said.iter().any(|line| line.contains("error")), "{said:?}");
    }
}
