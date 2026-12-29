// SPDX-License-Identifier: Apache-2.0

//! The tasks over a machine's history of times: `cargo xtask judge`, a
//! run's times on a tree judged against it ([`crate::judge`]), and `cargo xtask
//! deadlines`, the deadline of each job named and the histories replayed
//! against the deadlines ([`crate::deadline`]), and `cargo xtask
//! stage-one`, stage 1's processor time over the histories against its
//! bound ([`crate::times`]); and `cargo xtask keep`, a run the shell script
//! timed kept in its history ([`crate::history`]). Each that reads a
//! history of an older form, left behind, says once per program that its
//! level begins anew ([`crate::history::begun_anew`]).
//!
//! The judge says a test above its level against the landed run's records
//! by the program that keeps and compares them, `atomos-manual-build
//! records against` ([`SPLITTER`]), which reads a record's consoles by a
//! decoder the driver does not link: asked once a judging, for every such
//! test, and never deciding a verdict.

use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;
use atomos_test_record::qemu::{LANDED, timeline};

use crate::deadline::{self, Bounds};
use crate::process::Program;
use crate::task::{USAGE, failed, usage_error};
use crate::{history, times};

/// The program that splits a test's time against the landed run's record
/// of it: the one that keeps and compares the landed run's records.
const SPLITTER: &str = "atomos-manual-build";

/// How long the judge waits for [`SPLITTER`]'s split, its build in the
/// product's debug profile among it: its cold build took 76 s on a builder
/// of 64 cores at a load of 3.7 a core, and the split of a test reads its
/// two records, each console within 64 MiB.
const SPLIT_WITHIN: Duration = Duration::from_secs(600);

/// Why the judge has no split of its tests against the landed run's
/// records from [`SPLITTER`]: said after the program's name.
#[derive(Debug, thiserror::Error)]
enum Unsplit {
    /// It could not be started or waited for, or ran past its deadline.
    #[error("could not be asked")]
    Unasked(#[source] crate::process::Error),
    /// It ended other than with 0.
    #[error("ended with {status}: {last}")]
    Ended {
        /// The status it ended with.
        status: i32,
        /// The last line it said on its errors, or that it said none.
        last: String,
    },
    /// What it said is no UTF-8.
    #[error("said no UTF-8")]
    Unreadable,
    /// It said a line that is no test asked and what is said of it, or a
    /// test it said before.
    #[error("said a line that is no test asked and what is said of it, or a test twice: {line:?}")]
    Line {
        /// The line.
        line: String,
    },
    /// It said nothing of a test asked.
    #[error("said nothing of {test}")]
    Unsaid {
        /// The test.
        test: String,
    },
}

/// `cargo xtask judge`.
pub(crate) fn judge(arguments: &[String], output: &Output) -> ExitCode {
    let (replay, rest) = match arguments.split_first() {
        Some((first, rest)) if first == "--replay" => (true, rest),
        _ => (false, arguments),
    };
    let (path, tier, tree, recorded) = match rest {
        [path, tier] if replay => (path, tier, crate::judge::UNKNOWN_TREE, None),
        [path, tier, tree] if !replay => (path, tier, tree.as_str(), None),
        [path, tier, tree, records, phases] if !replay => (
            path,
            tier,
            tree.as_str(),
            Some((Path::new(records), Path::new(phases))),
        ),
        _ => {
            usage_error(
                output,
                "judge takes a history, a tier and the tree the run was on, and a run's records \
                 of its tests with the history of their phases: judge <history> <tier> <tree> \
                 [<records> <phases>], judge --replay <history> <tier>",
            );
            return ExitCode::from(USAGE);
        }
    };
    let (history, mut left) = match history::read_file(Path::new(path)) {
        Ok(read) => (read.kept, left_behind(read.left_behind, path)),
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    if replay {
        said_anew(output, &left);
        output.answer(&crate::judge::replay(
            &history,
            tier,
            crate::judge::Time::Wall,
        ));
        return ExitCode::SUCCESS;
    }
    let mut results = String::new();
    if let Err(error) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut results) {
        return failed(
            output,
            &format!(
                "the results could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    let phases = match recorded {
        Some((records, file)) => match recorded_phases(records, file, &results) {
            Ok((phases, anew)) => {
                left.extend(left_behind(anew, file));
                Some(phases)
            }
            Err(error) => return failed(output, &atomos_error::said(&error)),
        },
        None => None,
    };
    // Said once, whichever of the two was left behind.
    said_anew(output, &left);
    // A record that could not be read is said whatever its test's verdict:
    // the judge holds the test to its time alone.
    for (test, recorded) in phases.iter().flat_map(|phases| &phases.of) {
        if let crate::judge::Recorded::Unread { why } = recorded {
            output.note(&format!("{test}: {why}"));
        }
    }
    let answer = match crate::judge::judge(&history, tier, tree, &results, phases.as_ref()) {
        Ok(answer) => answer,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    let answer = compared_with_landed(answer, recorded.map(|(records, _)| records), output);
    if let (Some(phases), Some((_, file))) = (&phases, recorded) {
        let when = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .to_string();
        for row in phases.rows(&answer, tier, (&when, tree)) {
            if let Err(error) = history::append(file, &row) {
                return failed(output, &atomos_error::said(&error));
            }
        }
    }
    output.answer(&answer);
    ExitCode::SUCCESS
}

/// The judge's `answer` compared with the landed run's records, where the
/// run kept its tests' records under `records` and names the store of the
/// landed run's (`ATOMOS_CI_LANDED_RECORDS`): each test above its level said
/// with its split, as [`SPLITTER`] says it ([`against_landed`]), or, where
/// the split cannot be had, the answer as it is and why said once on
/// `output`. Where the run names no store, that is said once on `output`,
/// where a test is above its level; the answer stays as it is.
fn compared_with_landed(answer: String, records: Option<&Path>, output: &Output) -> String {
    let landed = std::env::var_os(LANDED).filter(|store| !store.is_empty());
    match (records, landed) {
        (Some(records), Some(store)) => {
            let splitter = crate::sysroot::handed(Path::new("."), &["records", "against"]);
            match against_landed(&answer, records, Path::new(&store), splitter) {
                Ok(said) => said,
                Err(error) => {
                    output.note(&format!(
                        "the times of the tests above their levels are not compared with the \
                         landed run's: {SPLITTER} {}",
                        atomos_error::said(&error)
                    ));
                    answer
                }
            }
        }
        (Some(_), None) if answer.lines().any(|line| above(line).is_some()) => {
            output.note(&format!(
                "no store of the landed run's records is named ({LANDED}): the times of the \
                 tests above their levels are not compared with the landed run's"
            ));
            answer
        }
        _ => answer,
    }
}

/// The history `path` in a list of those left behind, where `left` says it
/// was ([`history::Read::left_behind`]): none where it was not.
fn left_behind(left: bool, path: &(impl AsRef<Path> + ?Sized)) -> Vec<&Path> {
    if left {
        vec![path.as_ref()]
    } else {
        Vec::new()
    }
}

/// Said on `output`, once per program, where any of the histories `left` a
/// task judges by was left behind: that its level begins anew
/// ([`history::begun_anew`]).
fn said_anew(output: &Output, left: &[&Path]) {
    if let Some(said) = history::begun_anew(left) {
        output.note(&said);
    }
}

/// The phases each test of `results` -- a line a test, its name first --
/// spent its time in, by its record under `records`, where it kept one,
/// with the history of phases in the file `file`; and whether that history
/// was of an older form, left behind.
///
/// # Errors
///
/// The history cannot be read. A record that is there and cannot be read
/// is its test's, said beside it.
fn recorded_phases(
    records: &Path,
    file: &Path,
    results: &str,
) -> Result<(crate::judge::Phases, bool), history::Error> {
    let history::Read {
        kept: history,
        left_behind,
    } = history::read_file(file)?;
    let mut of = Vec::new();
    for line in results.lines() {
        let mut fields = line.split_whitespace();
        // A line that is no test and its seconds is the judge's to say.
        let (Some(test), Some(Ok(seconds))) = (fields.next(), fields.next().map(str::parse)) else {
            continue;
        };
        let path = atomos_test_record::qemu::Evidence::in_directory(&records.join(test)).timeline();
        let read = match std::fs::read_to_string(&path) {
            Ok(read) => timeline::read(&read)
                .map(|timed| crate::judge::phases_of(&timed, uncased(test), seconds))
                .map_or_else(
                    |error| unread_record(&path, &error),
                    crate::judge::Recorded::Phases,
                ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => unread_record(&path, &error),
        };
        of.push((test.to_owned(), read));
    }
    Ok((crate::judge::Phases { history, of }, left_behind))
}

/// The test a time is kept under names, `<test>` or `<test>[<case>]`
/// (`atomos_testkit::case`): its record's track is named after the test
/// alone, its directory after both.
fn uncased(test: &str) -> &str {
    test.strip_suffix(']')
        .and_then(|cased| cased.rsplit_once('['))
        .map_or(test, |(test, _)| test)
}

/// The judge's `answer`, each test it calls slow, high or moved said with
/// how its time differs from the landed run's: its record among `records`,
/// a test program's, against the one of the same program and test in the
/// landed run `store` keeps, or why it cannot be -- as `splitter`, the
/// command of [`SPLITTER`]'s `records against`, says it, asked once with
/// the store, the records and every such test, a line a test: the test, a
/// tab, what is said of it. No such test, and it is not asked.
///
/// # Errors
///
/// Why there is no split ([`Unsplit`]): it could not be started or waited
/// for, it ended other than with 0, or it said a line that is no test
/// asked and what is said of it, a test twice, or nothing of a test asked.
/// The answer is then the judge's as it was.
fn against_landed(
    answer: &str,
    records: &Path,
    store: &Path,
    splitter: Program,
) -> Result<String, Unsplit> {
    let mut tests: Vec<&str> = Vec::new();
    for test in answer.lines().filter_map(above) {
        if !tests.contains(&test) {
            tests.push(test);
        }
    }
    if tests.is_empty() {
        return Ok(answer.to_owned());
    }
    let asked = splitter.arg(store).arg(records).args(&tests);
    let said = asked.output(SPLIT_WITHIN).map_err(Unsplit::Unasked)?;
    if !said.exit.success() {
        let errors = String::from_utf8_lossy(&said.errors);
        return Err(Unsplit::Ended {
            status: said.exit.status(),
            last: errors
                .trim_end()
                .lines()
                .next_back()
                .unwrap_or("it said nothing on its errors")
                .to_owned(),
        });
    }
    let text = String::from_utf8(said.output).map_err(|_| Unsplit::Unreadable)?;
    let mut split: Vec<(&str, &str)> = Vec::new();
    for line in text.lines() {
        let Some((named, against)) = line.split_once('\t').filter(|(named, _)| {
            tests.contains(named) && !split.iter().any(|(known, _)| known == named)
        }) else {
            return Err(Unsplit::Line {
                line: line.to_owned(),
            });
        };
        split.push((named, against));
    }
    if let Some(unsaid) = tests
        .iter()
        .find(|test| !split.iter().any(|(known, _)| known == *test))
    {
        return Err(Unsplit::Unsaid {
            test: (*unsaid).to_owned(),
        });
    }
    Ok(said_beside(answer, |test| {
        split
            .iter()
            .find(|(known, _)| *known == test)
            .map_or_else(String::new, |(_, against)| (*against).to_owned())
    }))
}

/// The judge's `answer`, each line whose verdict is slow, high or moved with
/// what `against` says of its test after its words, on the same line -- a
/// tab or a line's end it says written as a space -- and every other line,
/// and every field before the words, as it was: what a line says of a
/// verdict and of what is kept is the judge's alone.
fn said_beside(answer: &str, against: impl Fn(&str) -> String) -> String {
    let mut said = String::new();
    for line in answer.lines() {
        match above(line) {
            Some(test) => {
                let beside = against(test).replace(['\t', '\n', '\r'], " ");
                let _ = writeln!(said, "{line}; {beside}");
            }
            None => {
                let _ = writeln!(said, "{line}");
            }
        }
    }
    said
}

/// The test of the judge's answer `line`, where its verdict is slow, high
/// or moved: a time above its level, which is compared with the landed
/// run's.
fn above(line: &str) -> Option<&str> {
    match line.splitn(4, '\t').collect::<Vec<_>>().as_slice() {
        [test, verdict, _, _] if matches!(*verdict, "slow" | "high" | "moved") => Some(test),
        _ => None,
    }
}

/// `cargo xtask deadlines <history> <tier> <floor> <unmeasured> <counted>`:
/// the deadline of each name on standard input, a line each -- its whole
/// seconds, a tab, the name -- by the CI's one rule over its runs in the
/// history kept under the tier whose result is one of the words of
/// `counted`, `floor` seconds at the least and `unmeasured` where none
/// counts, which is the ceiling of a run that hung too. The shell script's
/// test steps and acceptance tests are held to it, rather than to a rule
/// of the script's own.
pub(crate) fn deadlines(arguments: &[String], output: &Output) -> ExitCode {
    if let Some((first, histories)) = arguments.split_first()
        && first == "--replay"
    {
        return replayed(output, histories);
    }
    let [path, tier, floor, unmeasured, counted] = arguments else {
        usage_error(
            output,
            "deadlines takes a history, a tier, a floor, a bound and the results counted: \
             deadlines <history> <tier> <floor> <unmeasured> <counted>",
        );
        return ExitCode::from(USAGE);
    };
    let (Ok(floor), Ok(unmeasured)) = (floor.parse::<u64>(), unmeasured.parse::<u64>()) else {
        usage_error(
            output,
            "deadlines takes its floor and its bound in whole seconds",
        );
        return ExitCode::from(USAGE);
    };
    let history = match history::read(Path::new(path)) {
        Ok(read) => {
            said_anew(output, &left_behind(read.left_behind, path));
            read.kept
        }
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    // Read, matched and answered as the script's awk did, by their bytes,
    // whatever they are: a name is answered as it was asked, never refused.
    let mut names = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut names) {
        return failed(
            output,
            &format!(
                "the names could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    output.answer_bytes(&deadline::said(
        &history::fields(&history),
        tier,
        counted,
        &names,
        Bounds::new(Duration::from_secs(floor), Duration::from_secs(unmeasured)),
    ));
    ExitCode::SUCCESS
}

/// `cargo xtask deadlines --replay <history>...`: each machine's stage
/// history replayed against the deadlines the driver holds its jobs to
/// ([`deadline::replay`], measurement 0194), what each would have ended
/// and the least room each stage's passing runs had said: 0 where no run
/// that passed would have been ended, 1 where one would, or where a
/// history could not be read.
fn replayed(output: &Output, histories: &[String]) -> ExitCode {
    if histories.is_empty() {
        usage_error(
            output,
            "deadlines --replay takes the stage histories to replay: \
             deadlines --replay <history>...",
        );
        return ExitCode::from(USAGE);
    }
    let mut passed_ended = 0;
    let mut left = Vec::new();
    for path in histories {
        let history = match history::read_file(Path::new(path)) {
            Ok(read) => {
                left.extend(left_behind(read.left_behind, path));
                read.kept
            }
            Err(error) => return failed(output, &atomos_error::said(&error)),
        };
        let replay = deadline::replay(&history);
        passed_ended += replay.passed_ended();
        output.answer(&format!("{path}\n{replay}"));
    }
    said_anew(output, &left);
    if passed_ended == 0 {
        return ExitCode::SUCCESS;
    }
    failed(
        output,
        &format!(
            "the deadlines would have ended {passed_ended} run(s) that passed: \
             raise their stages' bounds (atomos_ci::deadline::bounds_of, measurement 0194)"
        ),
    )
}

/// `cargo xtask stage-one <history>...`: stage 1's processor time over the
/// whole runs of the commit tier the machines' stage histories kept since
/// its bound last stepped ([`times::stage_one`]) -- their count on each
/// machine, the directory a history lies in naming it, as the driver keeps
/// one a machine; the least and the most, their level and robust spread,
/// and the level and three spreads, the figure its next step is written
/// with (measurement 0220), against the bound in force, as the
/// repository's index writes it; and the same again in each band of the
/// machine's load a core the runs were made under: 0 where there is a
/// figure, 1 where no run was kept since, or what was to be read could not
/// be.
pub(crate) fn stage_one_figure(arguments: &[String], output: &Output) -> ExitCode {
    if arguments.is_empty() {
        usage_error(
            output,
            "stage-one takes the stage histories of the machines that ran stage 1: \
             stage-one <history>...",
        );
        return ExitCode::from(USAGE);
    }
    let mut read: Vec<&String> = Vec::new();
    let mut kept: Vec<(String, Vec<history::Row>)> = Vec::new();
    let mut left = Vec::new();
    for path in arguments {
        // A history named twice is counted once.
        if read.contains(&path) {
            continue;
        }
        read.push(path);
        match history::read_file(Path::new(path)) {
            Ok(rows) => {
                left.extend(left_behind(rows.left_behind, path));
                kept.push((machine_of(path), rows.kept));
            }
            Err(error) => return failed(output, &atomos_error::said(&error)),
        }
    }
    said_anew(output, &left);
    let stepped = std::env::current_dir()
        .map_err(crate::task::Error::Unplaced)
        .and_then(|here| Ok(crate::repository::root(&here)?))
        .and_then(|root| {
            let bound = crate::task::stage_one(&root)?;
            let stepped = last_step(&root)?;
            Ok((bound, stepped))
        });
    let (bound, (commit, since)) = match stepped {
        Ok((bound, Some(stepped))) => (bound, stepped),
        Ok((_, None)) => {
            return failed(
                output,
                &format!(
                    "no commit up to HEAD wrote stage 1's bound, the row {} of {}",
                    times::STAGE_ONE,
                    atomos_conformance::budgets::LIST
                ),
            );
        }
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    let Some(figures) = times::stage_one(&kept, since) else {
        return failed(
            output,
            &format!(
                "no whole run of the commit tier that says its processor time was kept since \
                 {commit}, which last stepped the bound, the row {} of {}: there is no figure \
                 yet",
                times::STAGE_ONE,
                atomos_conformance::budgets::LIST
            ),
        );
    };
    let mut machines: Vec<&str> = kept.iter().map(|(machine, _)| machine.as_str()).collect();
    machines.sort_unstable();
    machines.dedup();
    output.answer(&said_figure(&figures, &bound, &commit, &machines));
    ExitCode::SUCCESS
}

/// `cargo xtask keep <history> <tier> <tree> <seconds> <result> <name>`: a
/// run the shell script timed -- a test step's, an acceptance test's, the
/// most memory one held -- kept in the history `history` as the driver
/// keeps every row ([`history::append`]): ended now, under the tier and
/// the tree named, the fields it does not measure unsaid. 0 where it was
/// kept, 1 where it could not be.
pub(crate) fn keep(arguments: &[String], output: &Output) -> ExitCode {
    let [path, tier, tree, seconds, result, name] = arguments else {
        usage_error(
            output,
            "keep takes a history, a tier, a tree, the seconds, the result and the name: \
             keep <history> <tier> <tree> <seconds> <result> <name>",
        );
        return ExitCode::from(USAGE);
    };
    let Some(seconds) = seconds
        .parse::<f64>()
        .ok()
        .filter(|seconds| seconds.is_finite())
    else {
        usage_error(output, "keep takes its seconds as a finite number");
        return ExitCode::from(USAGE);
    };
    let row = history::Row {
        when: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .to_string(),
        tier: tier.clone(),
        tree: tree.clone(),
        seconds,
        result: result.clone(),
        name: name.clone(),
        processor: None,
        work: None,
        load: None,
    };
    match history::append(Path::new(path), &row) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// The machine whose history `path` is: the name of the directory it lies
/// in, as the driver keeps a machine's in one of its own
/// ([`crate::history::Places::directory`]); the path itself where it lies
/// in none it names.
fn machine_of(path: &str) -> String {
    Path::new(path)
        .parent()
        .and_then(Path::file_name)
        .map_or_else(
            || path.to_owned(),
            |name| name.to_string_lossy().into_owned(),
        )
}

/// The last commit up to `HEAD` that stepped stage 1's bound -- wrote one
/// other than its parent's, or the first -- and when it was committed, in
/// seconds since the epoch; none where no commit wrote one. A commit that
/// changed the file's comment alone is no step.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
fn last_step(root: &Path) -> Result<Option<(String, u64)>, crate::task::Error> {
    let bound_at = |revision: &str| -> Result<Option<Duration>, crate::task::Error> {
        let tree = crate::repository::commit(root, revision, &[atomos_conformance::budgets::LIST])?;
        Ok(tree
            .as_ref()
            .and_then(|tree| tree.file(atomos_conformance::budgets::LIST))
            .and_then(|bytes| times::Bound::read(&String::from_utf8_lossy(bytes)).ok())
            .map(|bound| bound.within))
    };
    for (commit, when) in crate::repository::changes(root, atomos_conformance::budgets::LIST)? {
        if bound_at(&commit)? != bound_at(&format!("{commit}^"))? {
            return Ok(Some((commit, when)));
        }
    }
    Ok(None)
}

/// What `figures` say against `bound`, last stepped by `commit`, over the
/// histories of `machines`, each named with its count of runs, none among
/// them.
fn said_figure(
    figures: &times::Figures,
    bound: &times::Bound,
    commit: &str,
    machines: &[&str],
) -> String {
    let all = &figures.all;
    let counts: Vec<String> = machines
        .iter()
        .map(|machine| {
            let runs = all.machines.get(*machine).copied().unwrap_or_default();
            format!("  {machine}: {runs}")
        })
        .collect();
    let said_of = |figure: &times::Figure| {
        format!(
            "processor: least {:.1} s, most {:.1} s; level {:.1} s, spread {:.1} s; \
             the level and three spreads: {:.1} s, {:.1} % of the bound left as room",
            figure.least,
            figure.most,
            figure.level,
            figure.spread,
            figure.figure(),
            100.0 * figure.room(bound.within),
        )
    };
    let bands: Vec<String> = figures
        .bands
        .iter()
        .map(|(band, figure)| {
            format!(
                "  {}: {} run(s); {}",
                band.said(),
                figure.runs(),
                said_of(figure)
            )
        })
        .collect();
    format!(
        "stage 1's bound: {} s, stepped down by {}; the row {} of {} last stepped by {commit}\n\
         whole runs of the commit tier kept since: {}, by machine\n{}\n{}\n\
         by the machine's load a core as the run started:\n{}\n",
        bound.within.as_secs(),
        times::STAGE_ONE_STEPS,
        times::STAGE_ONE,
        atomos_conformance::budgets::LIST,
        all.runs(),
        counts.join("\n"),
        said_of(all),
        bands.join("\n"),
    )
}

/// The record at `path` unread, for `error`: said beside its test, which
/// is judged as a test that kept none.
fn unread_record(path: &Path, error: &dyn std::error::Error) -> crate::judge::Recorded {
    crate::judge::Recorded::Unread {
        why: format!(
            "its record {} could not be read: {}",
            path.display(),
            atomos_error::said(error)
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::{prop, proptest};

    use super::{against_landed, said_beside, uncased};
    use crate::process::Program;

    /// Verifies: REQ-CI-6102. Technique: boundary. Oracle: specification.
    #[test]
    fn a_test_s_case_is_its_name_s_last_bracket() {
        // A case, none, an empty one, a bracket not at the end, one opened
        // and never closed, two.
        for (kept, test) in [
            ("t[v2]", "t"),
            ("t", "t"),
            ("t[]", "t"),
            ("t[v2]x", "t[v2]x"),
            ("t[v2", "t[v2"),
            ("t]", "t]"),
            ("t[a][b]", "t[a]"),
        ] {
            assert_eq!(uncased(kept), test, "{kept}");
        }
    }

    /// Verifies: REQ-CI-6106. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_verdict_of_a_time_above_its_level_is_said_against_the_landed_run() {
        // Rules: a verdict of slow, high or moved (each), ok, new and failed;
        // a line of fewer fields. Each row names whether `against` is said
        // beside it; the fields before the words are the judge's.
        let answer = "a\tslow\tslow\tits level 10.0 s\n\
                      b\thigh\thigh\tits level 10.0 s\n\
                      c\tmoved\tmoved\tits level moved\n\
                      d\tok\tok\tits level 10.0 s\n\
                      e\tnew\tok\t0 runs before\n\
                      f\tfailed\tfailed\tfailed, which judges no time\n\
                      g\tslow\n";
        let said = said_beside(answer, |test| format!("{test} split\tacross\nlines"));
        assert_eq!(
            said,
            "a\tslow\tslow\tits level 10.0 s; a split across lines\n\
             b\thigh\thigh\tits level 10.0 s; b split across lines\n\
             c\tmoved\tmoved\tits level moved; c split across lines\n\
             d\tok\tok\tits level 10.0 s\n\
             e\tnew\tok\t0 runs before\n\
             f\tfailed\tfailed\tfailed, which judges no time\n\
             g\tslow\n"
        );
    }

    /// Verifies: REQ-CI-6106. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_split_the_comparing_program_does_not_give_leaves_the_answer_as_it_was() {
        // The program that splits planted: one that answers each test above
        // its level, asked once with the store, the records and each such
        // test once, its words said beside every line of the test; one never
        // asked where no test is above its level; and one that is not there,
        // one that ends with 1, one that says a line of no test asked, one
        // that says a test twice and one that says nothing of a test asked:
        // each no split, and why, after which the judge keeps its answer as
        // it was.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (program, asked) = (
            directory.path().join("splitter"),
            directory.path().join("asked"),
        );
        let planted = |answers: &str| {
            atomos_testkit::executable::write(
                &program,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$@\" >\"{}\"\n{answers}",
                    asked.display()
                ),
                0o755,
            );
            Program::new(&program)
        };
        let (records, store) = (
            directory.path().join("records"),
            directory.path().join("store"),
        );
        let answer = "t\tslow\tslow\tits level 10.0 s\n\
                      u\tok\tok\tits level 10.0 s\n\
                      v\thigh\thigh\tits level 1.0 s\n\
                      t\tmoved\tmoved\tits level moved\n";
        let said = against_landed(
            answer,
            &records,
            &store,
            planted("printf 'v\\tagainst v\\nt\\tagainst the landed run of 9cf6fc58702: t\\n'\n"),
        )
        .expect("split");
        assert_eq!(
            said,
            "t\tslow\tslow\tits level 10.0 s; against the landed run of 9cf6fc58702: t\n\
             u\tok\tok\tits level 10.0 s\n\
             v\thigh\thigh\tits level 1.0 s; against v\n\
             t\tmoved\tmoved\tits level moved; against the landed run of 9cf6fc58702: t\n"
        );
        assert_eq!(
            std::fs::read_to_string(&asked).expect("asked"),
            format!("{}\n{}\nt\nv\n", store.display(), records.display())
        );
        std::fs::remove_file(&asked).expect("removed");
        let calm = "u\tok\tok\tits level 10.0 s\n";
        assert_eq!(
            against_landed(calm, &records, &store, planted("exit 1\n"))
                .map_err(|error| atomos_error::said(&error))
                .as_deref(),
            Ok(calm)
        );
        assert!(!asked.exists(), "asked of no test");
        let nowhere = Program::new(directory.path().join("no-such-program"));
        let refused = against_landed(answer, &records, &store, nowhere).expect_err("not there");
        let said = atomos_error::said(&refused);
        assert!(said.starts_with("could not be asked: "), "{said}");
        for (answers, why) in [
            (
                "echo 'it broke' >&2\nexit 1\n",
                "ended with 1: it broke".to_owned(),
            ),
            (
                "printf 't\\tagainst t\\nv\\tagainst v\\nw\\tagainst w\\n'\n",
                "said a line that is no test asked and what is said of it, or a test twice: \
                 \"w\\tagainst w\""
                    .to_owned(),
            ),
            (
                "printf 't\\tagainst t\\nt\\tagainst t\\nv\\tagainst v\\n'\n",
                "said a line that is no test asked and what is said of it, or a test twice: \
                 \"t\\tagainst t\""
                    .to_owned(),
            ),
            (
                "printf 'v against v\\n'\n",
                "said a line that is no test asked and what is said of it, or a test twice: \
                 \"v against v\""
                    .to_owned(),
            ),
            (
                "printf 'v\\tagainst v\\n'\n",
                "said nothing of t".to_owned(),
            ),
        ] {
            assert_eq!(
                against_landed(answer, &records, &store, planted(answers))
                    .map_err(|error| atomos_error::said(&error)),
                Err(why),
                "{answers}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6106. Technique: property. Oracle: specification.
        #[test]
        fn what_is_said_beside_a_verdict_never_changes_it(
            lines in prop::collection::vec(
                (
                    "[a-z:_\\[\\]]{1,12}",
                    prop::sample::select(vec!["ok", "new", "high", "moved", "slow", "failed"]),
                    prop::sample::select(vec!["ok", "high", "moved", "slow", "failed"]),
                    "[ -~]{0,30}",
                ),
                0..8,
            ),
            against in "[ -~\t\n]{0,40}",
        ) {
            // Any answer of the judge's and anything said against the landed
            // run, tabs and line ends among it: each line's test, verdict,
            // kept result and words as they were, in the same order.
            let mut answer = String::new();
            for (test, verdict, kept, words) in &lines {
                writeln!(answer, "{test}\t{verdict}\t{kept}\t{words}").expect("a string takes it");
            }
            let said = said_beside(&answer, |_| against.clone());
            let read: Vec<Vec<&str>> = said.lines().map(|line| line.splitn(4, '\t').collect()).collect();
            assert_eq!(read.len(), lines.len());
            for (fields, (test, verdict, kept, words)) in read.iter().zip(&lines) {
                assert_eq!(&fields[..3], [test.as_str(), verdict, kept]);
                assert!(fields[3].starts_with(words.as_str()));
            }
        }
    }
}
