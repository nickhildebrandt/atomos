// SPDX-License-Identifier: Apache-2.0

//! The tasks over a machine's history of times: `cargo xtask judge`, a
//! run's times on a tree judged against it ([`crate::judge`]), and `cargo xtask
//! deadlines`, the deadline of each job named and the histories replayed
//! against the deadlines ([`crate::deadline`]).

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;

use crate::deadline::{self, Bounds};
use crate::history;
use crate::task::{USAGE, failed, usage_error};

/// `cargo xtask judge`.
pub(crate) fn judge(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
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
                "judge takes a history, a tier and the tree the run was on, and a run's records \
                 of its tests with the history of their phases: judge <history> <tier> <tree> \
                 [<records> <phases>], judge --replay <history> <tier>",
            );
            return ExitCode::from(USAGE);
        }
    };
    let history = match history::read_file(Path::new(path)) {
        Ok(history) => history,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    if replay {
        atomos_output::answer(&crate::judge::replay(
            &history,
            tier,
            crate::judge::Time::Wall,
        ));
        return ExitCode::SUCCESS;
    }
    let mut results = String::new();
    if let Err(error) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut results) {
        return failed(
            &output,
            &format!(
                "the results could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    let phases = match recorded.map(|(records, phases)| recorded_phases(records, phases, &results))
    {
        Some(Err(error)) => return failed(&output, &atomos_error::said(&error)),
        Some(Ok(phases)) => Some(phases),
        None => None,
    };
    // A record that could not be read is said whatever its test's verdict:
    // the judge holds the test to its time alone.
    for (test, recorded) in phases.iter().flat_map(|phases| &phases.of) {
        if let crate::judge::Recorded::Unread { why } = recorded {
            output.note(&format!("{test}: {why}"));
        }
    }
    let answer = match crate::judge::judge(&history, tier, tree, &results, phases.as_ref()) {
        Ok(answer) => answer,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    if let (Some(phases), Some((_, file))) = (&phases, recorded) {
        let when = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .to_string();
        for row in phases.rows(&answer, tier, (&when, tree)) {
            if let Err(error) = history::append(file, &row) {
                return failed(&output, &atomos_error::said(&error));
            }
        }
    }
    atomos_output::answer(&answer);
    ExitCode::SUCCESS
}

/// The phases each test of `results` -- a line a test, its name first --
/// spent its time in, by its record under `records`, where it kept one,
/// with the history of phases in the file `file`.
///
/// # Errors
///
/// The history cannot be read. A record that is there and cannot be read
/// is its test's, said beside it.
fn recorded_phases(
    records: &Path,
    file: &Path,
    results: &str,
) -> Result<crate::judge::Phases, history::Error> {
    let history = history::read_file(file)?;
    let mut of = Vec::new();
    for line in results.lines() {
        let mut fields = line.split_whitespace();
        // A line that is no test and its seconds is the judge's to say.
        let (Some(test), Some(Ok(seconds))) = (fields.next(), fields.next().map(str::parse)) else {
            continue;
        };
        let path = atomos_test_record::qemu::Evidence::in_directory(&records.join(test)).timeline();
        let read = match std::fs::read_to_string(&path) {
            Ok(read) => crate::bench::timeline::read(&read)
                .map(|timed| crate::judge::phases_of(&timed, test, seconds))
                .map_or_else(
                    |error| unread_record(&path, &error),
                    crate::judge::Recorded::Phases,
                ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => unread_record(&path, &error),
        };
        of.push((test.to_owned(), read));
    }
    Ok(crate::judge::Phases { history, of })
}

/// `cargo xtask deadlines <history> <tier> <floor> <unmeasured> <counted>`:
/// the deadline of each name on standard input, a line each -- its whole
/// seconds, a tab, the name -- by the CI's one rule over its runs in the
/// history kept under the tier whose result is one of the words of
/// `counted`, `floor` seconds at the least and `unmeasured` where none
/// counts, which is the ceiling of a run that hung too. The shell script's
/// test steps and acceptance tests are held to it, rather than to a rule
/// of the script's own.
pub(crate) fn deadlines(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    if let Some((first, histories)) = arguments.split_first()
        && first == "--replay"
    {
        return replayed(&output, histories);
    }
    let [path, tier, floor, unmeasured, counted] = arguments else {
        usage_error(
            "deadlines takes a history, a tier, a floor, a bound and the results counted: \
             deadlines <history> <tier> <floor> <unmeasured> <counted>",
        );
        return ExitCode::from(USAGE);
    };
    let (Ok(floor), Ok(unmeasured)) = (floor.parse::<u64>(), unmeasured.parse::<u64>()) else {
        usage_error("deadlines takes its floor and its bound in whole seconds");
        return ExitCode::from(USAGE);
    };
    let history = match history::read(Path::new(path)) {
        Ok(history) => history,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    // Read, matched and answered as the script's awk did, by their bytes,
    // whatever they are: a name is answered as it was asked, never refused.
    let mut names = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut names) {
        return failed(
            &output,
            &format!(
                "the names could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    atomos_output::answer_bytes(&deadline::said(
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
            "deadlines --replay takes the stage histories to replay: \
             deadlines --replay <history>...",
        );
        return ExitCode::from(USAGE);
    }
    let mut passed_ended = 0;
    for path in histories {
        let history = match history::read_file(Path::new(path)) {
            Ok(history) => history,
            Err(error) => return failed(output, &atomos_error::said(&error)),
        };
        let replay = deadline::replay(&history);
        passed_ended += replay.passed_ended();
        atomos_output::answer(&format!("{path}\n{replay}"));
    }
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
