// SPDX-License-Identifier: Apache-2.0

//! The tasks over a machine's history of times: `cargo xtask __judge`, a
//! run's times judged against it ([`crate::judge`]), and `cargo xtask
//! history verify`, a history judged again as each of its runs was;
//! `cargo xtask __deadlines`, the deadline of each job named, and `cargo
//! xtask deadline verify`, the histories replayed against the deadlines
//! ([`crate::deadline`]).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::Invocation;

use crate::deadline::{self, Bounds};
use crate::history;
use crate::model::Kept;
use crate::task::grammar::{COUNTED, FLOOR, HISTORY, TIER, UNMEASURED};
use crate::task::{Misread, RECORDED, USAGE, failed, operands, output, path_of, required};

/// `cargo xtask history verify --tier <TIER> <HISTORY>`: the history
/// judged again as each of its runs was, on the clock.
pub(crate) fn replay(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = output(invocation);
    let tier = required::<Kept>(invocation, &TIER)?;
    let path = crate::task::operand::<PathBuf>(invocation, 0)?;
    Ok(match history::read_file(&path) {
        Ok(history) => {
            atomos_output::answer(&crate::judge::replay(
                &history,
                tier.word(),
                crate::judge::Time::Wall,
            ));
            ExitCode::SUCCESS
        }
        Err(error) => failed(&output, &atomos_error::said(&error)),
    })
}

/// `cargo xtask __judge --history <FILE> --tier <TIER> [<RECORDS>
/// <PHASES>]`: the run's results on standard input judged against the
/// history, and with the run's records of its QEMU tests the phase that
/// grew named, each test's phases added to the history `PHASES`.
pub(crate) fn judge(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let path = required::<PathBuf>(invocation, &HISTORY)?;
    let tier = required::<Kept>(invocation, &TIER)?;
    let records = operands::<PathBuf>(invocation, 0)?;
    let phases = operands::<PathBuf>(invocation, 1)?;
    Ok(judged(invocation, &path, tier, (&records, &phases)))
}

/// `__judge`'s work, its words read: the history at `path`, the `tier`,
/// and the run's records with the history of their phases, where given.
fn judged(
    invocation: &Invocation,
    path: &Path,
    tier: Kept,
    (records, phases): (&[PathBuf], &[PathBuf]),
) -> ExitCode {
    let output = output(invocation);
    let recorded = match (records.first(), phases.first()) {
        (Some(records), Some(phases)) => Some((records.as_path(), phases.as_path())),
        (None, None) => None,
        _ => {
            output.error(&format!(
                "{}: a run's records go with the history of their phases: RECORDS PHASES",
                path_of(invocation)
            ));
            return ExitCode::from(USAGE);
        }
    };
    let tier = tier.word();
    let history = match history::read_file(path) {
        Ok(history) => history,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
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
    let answer = match crate::judge::judge(&history, tier, &results, phases.as_ref()) {
        Ok(answer) => answer,
        Err(error) => return failed(&output, &atomos_error::said(&error)),
    };
    if let (Some(phases), Some((_, file))) = (&phases, recorded) {
        let when = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .to_string();
        let commit: String = std::env::var("ATOMOS_COMMIT").map_or_else(
            |_| "-".to_owned(),
            |commit| commit.chars().take(10).collect(),
        );
        for row in phases.rows(&answer, tier, (&when, &commit)) {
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
        let path = records.join(test).join(RECORDED);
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

/// `cargo xtask __deadlines --history <FILE> --tier <TIER> --floor
/// <SECONDS> --unmeasured <SECONDS> --counted '<RESULT>...'`: the deadline
/// of each name on standard input, a line each -- its whole seconds, a tab,
/// the name -- by the CI's one rule over its runs in the history kept under
/// the tier whose result is one of the words of `--counted`, `--floor`
/// seconds at the least and `--unmeasured` where none counts, which is the
/// ceiling of a run that hung too. The shell script's test steps and
/// acceptance tests are held to it, rather than to a rule of the script's
/// own.
pub(crate) fn deadlines(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = output(invocation);
    let path = required::<PathBuf>(invocation, &HISTORY)?;
    let tier = required::<Kept>(invocation, &TIER)?;
    let floor = required::<u64>(invocation, &FLOOR)?;
    let unmeasured = required::<u64>(invocation, &UNMEASURED)?;
    let counted = required::<String>(invocation, &COUNTED)?;
    let history = match history::read(&path) {
        Ok(history) => history,
        Err(error) => return Ok(failed(&output, &atomos_error::said(&error))),
    };
    // Read, matched and answered as the script's awk did, by their bytes,
    // whatever they are: a name is answered as it was asked, never refused.
    let mut names = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut names) {
        return Ok(failed(
            &output,
            &format!(
                "the names could not be read: {}",
                atomos_error::said(&error)
            ),
        ));
    }
    atomos_output::answer_bytes(&deadline::said(
        &history::fields(&history),
        tier.word(),
        &counted,
        &names,
        Bounds::new(Duration::from_secs(floor), Duration::from_secs(unmeasured)),
    ));
    Ok(ExitCode::SUCCESS)
}

/// `cargo xtask deadline verify <HISTORY>...`: each machine's stage history
/// replayed against the deadlines the driver holds its jobs to
/// ([`deadline::replay`], measurement 0194), what each would have ended and
/// the least room each stage's passing runs had said: 0 where no run that
/// passed would have been ended, 1 where one would, or where a history
/// could not be read.
pub(crate) fn replayed(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = output(invocation);
    let histories = operands::<PathBuf>(invocation, 0)?;
    let mut passed_ended = 0;
    for path in &histories {
        let history = match history::read_file(path) {
            Ok(history) => history,
            Err(error) => return Ok(failed(&output, &atomos_error::said(&error))),
        };
        let replay = deadline::replay(&history);
        passed_ended += replay.passed_ended();
        atomos_output::answer(&format!("{}\n{replay}", path.display()));
    }
    if passed_ended == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    Ok(failed(
        &output,
        &format!(
            "the deadlines would have ended {passed_ended} run(s) that passed: \
             raise their stages' bounds (atomos_ci::deadline::bounds_of, measurement 0194)"
        ),
    ))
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
