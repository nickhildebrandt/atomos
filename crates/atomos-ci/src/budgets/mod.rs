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
//! ([`crate::plan::Need::alone`]) -- it runs each test of
//! `ci/absolute-budgets.tsv` ([`LIST`]), one program at a time, telling it
//! that the machine is reserved for it (`ATOMOS_RESERVED_MACHINE=1`), under
//! which too few runs alone fail the budget. It begins only once the
//! machine is quiet ([`quiet`]), and waits for that again before each
//! program; where the machine does not become quiet within
//! [`QUIET_WITHIN`], the stage is red, naming what ran.
//!
//! The whole step takes [`STEP`] at the most: each wait and each program is
//! bounded by what is left of it. A test it cannot run -- its program not
//! built, the test not listed, filtered away or ignored -- fails it: a
//! budget the stage did not judge is no budget judged.

pub mod quiet;

use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::flakes::rounds::Unit;
use crate::flakes::{self, Scope};
use crate::process::Program;
use crate::run::Outcome;

/// The list of the absolute budgets, from the repository's root.
pub const LIST: &str = "ci/absolute-budgets.tsv";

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
    /// The list could not be read.
    #[error("{LIST} could not be read")]
    Unread(#[source] std::io::Error),
    /// A row is not of its form, by its line.
    #[error("{LIST}:{0}: a row is <crate>, <target>, <test> and why, a tab between each")]
    Unformed(usize),
    /// A row's column is empty, by its line.
    #[error("{LIST}:{0}: a column is empty")]
    Empty(usize),
    /// The machine was not quiet, or its time could not be measured.
    #[error(transparent)]
    Quiet(#[from] quiet::Error),
    /// The workspace's crates could not be read.
    #[error("the workspace's crates could not be read")]
    Workspace(#[source] flakes::Error),
    /// cargo could not be run to its end.
    #[error("cargo could not build the budgets' test programs")]
    Cargo(#[source] crate::process::Error),
    /// cargo ran, and the programs did not build.
    #[error("the budgets' test programs did not build (exit {0})")]
    Unbuilt(i32),
}

/// A row of the list: a test, by its crate, its target as cargo names it,
/// and its name as its program lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Its crate.
    pub krate: String,
    /// Its target, `test/<name>` or `lib/<name>`.
    pub target: String,
    /// The test.
    pub test: String,
}

/// The list's `text` read: its rows, in their order.
///
/// # Errors
///
/// The first row out of its form, by its line: fewer than four columns, or
/// an empty one.
pub fn read(text: &str) -> Result<Vec<Row>, Error> {
    let mut rows = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let columns: Vec<&str> = line.splitn(4, '\t').collect();
        let [krate, target, named, why] = columns[..] else {
            return Err(Error::Unformed(index + 1));
        };
        if [krate, target, named, why]
            .iter()
            .any(|column| column.trim().is_empty())
        {
            return Err(Error::Empty(index + 1));
        }
        rows.push(Row {
            krate: krate.to_owned(),
            target: target.to_owned(),
            test: named.to_owned(),
        });
    }
    Ok(rows)
}

/// How a program's run of one test came out, by what it said: `None` where
/// it passed the test, having run it; otherwise why it failed.
#[must_use]
pub fn judged(row: &Row, exit: crate::process::Exit, output: &str) -> Option<String> {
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

/// The job: the stage run in the repository at `root`, what it does written
/// to `log`.
#[must_use]
pub fn run(root: &Path, mut log: File) -> Outcome {
    let mut say = |line: &str| {
        let _ = writeln!(log, "{line}");
    };
    let began = Instant::now();
    let outcome = ran(
        root,
        &Program::cargo(),
        began + STEP,
        &mut say,
        &mut quiet::measured,
        &mut built,
    );
    say(&format!(
        "the step took {} s of its {} s",
        began.elapsed().as_secs(),
        STEP.as_secs()
    ));
    outcome
}

/// What builds the workspace's test programs at a root by a cargo, within
/// what is left until its deadline, saying what it met: [`built`], or a
/// test's own.
type Build<'a> =
    dyn FnMut(&Path, &Program, Instant, &mut dyn FnMut(&str)) -> Result<Vec<Unit>, Error> + 'a;

/// What measures a window of the machine's time, from the kernel's files
/// at a path, over a span: [`quiet::measured`], or a test's own.
type Measure<'a> = dyn FnMut(&Path, Duration) -> Result<quiet::Window, quiet::Error> + 'a;

/// [`run`]'s work, each line said to `say`, ended by `until`, the machine's
/// windows of [`quiet::WINDOW`] measured by `measure` from [`quiet::PROC`]
/// and the programs built by `build` with `cargo`.
fn ran(
    root: &Path,
    cargo: &Program,
    until: Instant,
    say: &mut dyn FnMut(&str),
    measure: &mut Measure<'_>,
    build: &mut Build<'_>,
) -> Outcome {
    let failed = |say: &mut dyn FnMut(&str), error: &Error| {
        let why = format!("budgets: {}", atomos_error::said(error));
        say(&format!("  FAIL  {why}"));
        Outcome::Failed(why)
    };
    let rows = match std::fs::read_to_string(root.join(LIST))
        .map_err(Error::Unread)
        .and_then(|text| read(&text))
    {
        Ok(rows) => rows,
        Err(error) => return failed(say, &error),
    };
    if rows.is_empty() {
        say(&format!(
            "{LIST} names no absolute budget: nothing to judge"
        ));
        return Outcome::Passed;
    }
    let mut window = || measure(Path::new(quiet::PROC), quiet::WINDOW);
    // The machine quiet before anything of the stage's own runs.
    let first = Instant::now() + QUIET_WITHIN;
    if let Err(error) = quiet::waited(first.min(until), say, &mut window) {
        return failed(say, &error.into());
    }
    let units = match build(root, cargo, until, say) {
        Ok(units) => units,
        Err(error) => return failed(say, &error),
    };
    let mut failures = Vec::new();
    for row in &rows {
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
            return failed(say, &error.into());
        }
        let started = Instant::now();
        let said = Program::new(&unit.program)
            .args(["--exact", &row.test, "--nocapture", "--test-threads=1"])
            .env(RESERVED_MACHINE, "1")
            .current_dir(&unit.directory)
            .output(until.saturating_duration_since(Instant::now()));
        let said = match said {
            Ok(said) => said,
            Err(error) => {
                failures.push(atomos_error::said(&error));
                continue;
            }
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
        if let Some(why) = judged(row, said.exit, &output) {
            failures.push(why);
        }
    }
    if failures.is_empty() {
        say(&format!(
            "every absolute budget of {LIST} judged on a machine reserved for it: {}",
            rows.len()
        ));
        return Outcome::Passed;
    }
    for why in &failures {
        say(&format!("  FAIL  budgets: {why}"));
    }
    Outcome::Failed(format!("budgets: {}", failures.join("; ")))
}

/// The test programs of the workspace at `root`, built by `cargo` as the
/// flakes stage of the same tier built them before -- every crate's, so
/// that cargo resolves the same features and finds them built -- within
/// what is left until `until`.
///
/// # Errors
///
/// Why they could not be built.
fn built(
    root: &Path,
    cargo: &Program,
    until: Instant,
    say: &mut dyn FnMut(&str),
) -> Result<Vec<Unit>, Error> {
    let workspace = flakes::workspace(root).map_err(Error::Workspace)?;
    let built = cargo
        .clone()
        .arg("test")
        .arg("--locked")
        .args(flakes::selection(root, &Scope::Every, &workspace))
        .args(["--no-run", "--message-format=json"])
        .current_dir(root)
        .output(until.saturating_duration_since(Instant::now()))
        .map_err(Error::Cargo)?;
    if !built.exit.success() {
        say(&String::from_utf8_lossy(&built.errors));
        return Err(Error::Unbuilt(built.exit.status()));
    }
    Ok(flakes::units(&String::from_utf8_lossy(&built.output)))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::quiet::{self, Window};
    use super::{Error, LIST, RESERVED_MACHINE, Row, judged, ran, read};
    use crate::flakes::rounds::Unit;
    use crate::process::{Exit, Program};
    use crate::run::Outcome;

    fn row() -> Row {
        Row {
            krate: "atomos-a".to_owned(),
            target: "test/speed".to_owned(),
            test: "the_work_keeps_its_budget".to_owned(),
        }
    }

    /// Verifies: REQ-CI-6086. Technique: partition (rows, comments and
    /// blank lines, a row short of a column, a column blank). Oracle:
    /// specification -- the list's header.
    #[test]
    fn the_list_is_read_row_by_row_each_naming_its_test() {
        let read = |text: &str| read(text).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            read("# kind: data\n\natomos-a\ttest/speed\tthe_work_keeps_its_budget\tten ms\n"),
            Ok(vec![row()])
        );
        assert_eq!(
            read("#\natomos-a\ttest/speed\tthe_work\n"),
            Err(
                "ci/absolute-budgets.tsv:2: a row is <crate>, <target>, <test> and why, a tab \
                 between each"
                    .to_owned()
            )
        );
        assert_eq!(
            read("atomos-a\t\tthe_work\twhy\n"),
            Err("ci/absolute-budgets.tsv:1: a column is empty".to_owned())
        );
        // The repository's own list is in its form.
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ci/absolute-budgets.tsv"
        ))
        .expect("the list read");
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
        }
    }

    fn quiet() -> Window {
        Window {
            busy: 2,
            busiest: Vec::new(),
        }
    }

    /// A build of no program: the stage's machine waits are what is asked.
    fn unbuilt(
        _: &Path,
        _: &Program,
        _: Instant,
        _: &mut dyn FnMut(&str),
    ) -> Result<Vec<Unit>, Error> {
        Err(Error::Unbuilt(7))
    }

    /// The list at `root`, its rows `rows`.
    fn listed(root: &Path, rows: &str) {
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(root.join(LIST), format!("# kind: data\n{rows}")).expect("written");
    }

    /// Verifies: REQ-CI-6086. Technique: partition (a list that cannot be
    /// read, one of no budget, a machine that never becomes quiet, one
    /// whose time cannot be read). Oracle: specification -- the stage
    /// begins only on a quiet machine and is red, naming what ran, where
    /// none comes.
    #[test]
    fn the_stage_begins_only_on_a_quiet_machine_and_is_red_naming_what_ran() {
        let root = tempfile::tempdir().expect("a directory");
        let far = Instant::now() + Timeout::Answer.duration();
        let unread = super::run(root.path(), tempfile::tempfile().expect("a log"));
        assert!(
            matches!(&unread, Outcome::Failed(why) if why.starts_with("budgets: ci/absolute-budgets.tsv could not be read")),
            "{unread:?}"
        );
        listed(root.path(), "");
        assert_eq!(
            ran(
                root.path(),
                &Program::cargo(),
                far,
                &mut |_| {},
                &mut |_, _| Ok(busy()),
                &mut unbuilt
            ),
            Outcome::Passed
        );
        listed(root.path(), "atomos-a\ttest/speed\tthe_work\twhy\n");
        let mut said = Vec::new();
        let busy_machine = ran(
            root.path(),
            &Program::cargo(),
            Instant::now(),
            &mut |line| said.push(line.to_owned()),
            &mut |_, _| Ok(busy()),
            &mut unbuilt,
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
                far,
                &mut |_| {},
                &mut |_, _| {
                    Err(quiet::Error::Unformed {
                        path: "/proc/stat".into(),
                    })
                },
                &mut unbuilt
            ),
            Outcome::Failed("budgets: /proc/stat's first line is not of its form".to_owned())
        );
        assert_eq!(
            ran(
                root.path(),
                &Program::cargo(),
                far,
                &mut |_| {},
                &mut |_, _| Ok(quiet()),
                &mut unbuilt
            ),
            Outcome::Failed(
                "budgets: the budgets' test programs did not build (exit 7)".to_owned()
            )
        );
        listed(root.path(), "atomos-a\ttest/speed\n");
        assert!(matches!(
            ran(root.path(), &Program::cargo(), far, &mut |_| {}, &mut |_, _| Ok(quiet()), &mut unbuilt),
            Outcome::Failed(why) if why.contains("a row is <crate>")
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
        };
        let units = vec![
            unit(&own, "lib/atomos_ci"),
            unit(Path::new("/bin/false"), "test/false"),
            unit(&root.path().join("gone"), "test/gone"),
        ];
        let stand_in = "budgets::tests::a_budget_the_stage_runs_is_told_the_machine_is_reserved";
        listed(
            root.path(),
            &format!("atomos-ci\tlib/atomos_ci\t{stand_in}\twhy\n"),
        );
        let mut said = Vec::new();
        let mut windows = 0;
        let passed = ran(
            root.path(),
            &Program::cargo(),
            far,
            &mut |line| said.push(line.to_owned()),
            &mut |_, _| {
                windows += 1;
                Ok(quiet())
            },
            &mut |_, _, _, _| Ok(units.clone()),
        );
        assert_eq!(passed, Outcome::Passed, "{said:#?}");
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
            "atomos-ci\ttest/false\tthe_work\twhy\n\
             atomos-ci\ttest/gone\tthe_work\twhy\n\
             atomos-ci\ttest/none\tthe_work\twhy\n\
             atomos-ci\tlib/atomos_ci\tno_such_test\twhy\n",
        );
        let mut said = Vec::new();
        let failed = ran(
            root.path(),
            &Program::cargo(),
            far,
            &mut |line| said.push(line.to_owned()),
            &mut |_, _| Ok(quiet()),
            &mut |_, _, _, _| Ok(units.clone()),
        );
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
            "atomos-ci test/none is no test program cargo built: ci/absolute-budgets.tsv names \
             the_work"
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
        }];
        listed(root.path(), "atomos-ci\ttest/false\tthe_work\twhy\n");
        let mut windows = 0;
        let busy_later = ran(
            root.path(),
            &Program::cargo(),
            Instant::now() + super::quiet::WINDOW / 2,
            &mut |_| {},
            &mut |_, _| {
                windows += 1;
                Ok(if windows == 1 { quiet() } else { busy() })
            },
            &mut |_, _, _, _| Ok(units.clone()),
        );
        assert!(
            matches!(&busy_later, Outcome::Failed(why) if why.starts_with("budgets: the machine was not quiet")),
            "{busy_later:?}"
        );
        let ran_out = ran(
            root.path(),
            &Program::cargo(),
            Instant::now(),
            &mut |_| {},
            &mut |_, _| Ok(quiet()),
            &mut |_, _, _, _| Ok(units.clone()),
        );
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
        let units = super::built(root.path(), &cargo, far, &mut |_| {}).expect("built");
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
