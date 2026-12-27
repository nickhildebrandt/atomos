// SPDX-License-Identifier: Apache-2.0

//! The tasks over a machine's history of times: `cargo xtask judge`, a
//! run's times on a tree judged against it ([`crate::judge`]), and `cargo xtask
//! deadlines`, the deadline of each job named and the histories replayed
//! against the deadlines ([`crate::deadline`]).

use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;

use crate::deadline::{self, Bounds};
use crate::history;
use crate::task::{RECORDED, USAGE, failed, usage_error};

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
    // The store of the landed run's records, where the run names one: each
    // test above its level said against it; where it names none, that said
    // once, where a test is above its level.
    let landed = std::env::var_os(crate::records::LANDED).filter(|store| !store.is_empty());
    let answer = match (recorded, landed) {
        (Some((records, _)), Some(store)) => against_landed(&answer, records, Path::new(&store)),
        (Some(_), None) if answer.lines().any(|line| above(line).is_some()) => {
            output.note(&format!(
                "no store of the landed run's records is named ({}): the times of the tests \
                 above their levels are not compared with the landed run's",
                crate::records::LANDED
            ));
            answer
        }
        _ => answer,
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
        let path = records.join(test).join(RECORDED);
        let read = match std::fs::read_to_string(&path) {
            Ok(read) => crate::bench::timeline::read(&read)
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
    Ok(crate::judge::Phases { history, of })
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
/// landed run `store` keeps, or why it cannot be (`crate::records`).
fn against_landed(answer: &str, records: &Path, store: &Path) -> String {
    // The store read where a verdict asks it alone, once.
    let landed = std::cell::OnceCell::new();
    said_beside(answer, |test| {
        match landed.get_or_init(|| crate::records::Landed::kept_in(store)) {
            Ok(landed) => landed.against(records, test),
            Err(error) => format!("against no landed run: {}", atomos_error::said(error)),
        }
    })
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

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::{prop, proptest};

    use super::{against_landed, said_beside, uncased};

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

    /// Verifies: REQ-CI-6106. Technique: partition. Oracle: specification.
    #[test]
    fn a_slow_test_is_said_against_the_landed_run_the_store_keeps() {
        // Partition of the store: one that keeps a landed run, and one that
        // keeps none; a test the landed run kept a record of -- one of a
        // test that never ended, which the comparison says it cannot read --
        // and an ok one, said as it was.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        for run in ["run/qemu-5c117d2fc64f842c/t", "now/qemu-0123456789abcdef/t"] {
            let record = directory.path().join(run);
            std::fs::create_dir_all(&record).expect("made");
            std::fs::write(record.join("timeline.json"), "[\n").expect("written");
        }
        let store = directory.path().join("store");
        crate::records::keep(&directory.path().join("run"), &store, "9cf6fc58702").expect("kept");
        let records = directory.path().join("now/qemu-0123456789abcdef");
        let answer = "t\tslow\tslow\tits level 10.0 s\nu\tok\tok\tits level 10.0 s\n";
        let said = against_landed(answer, &records, &store);
        let lines: Vec<&str> = said.lines().collect();
        assert!(
            lines[0].starts_with(
                "t\tslow\tslow\tits level 10.0 s; against the landed run of 9cf6fc58702: \
                 its landed record cannot be read: "
            ),
            "{said}"
        );
        assert_eq!(lines[1], "u\tok\tok\tits level 10.0 s");
        let none = against_landed(answer, &records, &directory.path().join("none"));
        assert!(
            none.starts_with("t\tslow\tslow\tits level 10.0 s; against no landed run: "),
            "{none}"
        );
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
