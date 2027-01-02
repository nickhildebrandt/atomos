// SPDX-License-Identifier: Apache-2.0

//! A person's suite and its report (`command-reports`, decision 0277 §5,
//! roadmap M3.153): the command run as every command of a claim is, and the
//! report it wrote read by what the file is -- JUnit's XML, CTRF or TAP --
//! with `atomos-test-record`'s readers (`atomos_test_record::suite`), each
//! case of it said as a result of its own after the claim's own answer.
//!
//! What is read is this run's alone: a report left at the place -- by an
//! earlier round, asked again after a disturbance -- is removed before the
//! command runs, never followed where it is a link, and a place that holds
//! anything but a file fails the claim unasked. The report's directory is
//! held first, reached from the root name by name through no link, and the
//! report is removed and read by its name in that held directory alone: a
//! directory of the path the suite turns into a link, or renames, after the
//! daemon held it moves neither the file the daemon removes nor the one it
//! reads. A folder the suite makes, or removes and makes anew, is walked to
//! again after the run, the same way.

use std::ffi::OsStr;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path};

use atomos_syscall::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, open_beneath, openat, statat, unlinkat,
};
use atomos_syscall_process::Errno;
use atomos_test_record::Status;
use atomos_test_record::suite::{Case, Report};
use atomos_test_world::answer::Verdict;

use super::Answer;
use super::running::{Ran, Unran, output_of};

/// What came of a suite: the claim's own answer, and each case of the report
/// in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Suite {
    /// The claim's own answer: it holds where the command exited with status
    /// 0, its report was read and no case of it failed.
    pub(crate) answer: Answer,
    /// Each case the report holds, as its line says it.
    pub(crate) cases: Vec<Said>,
}

/// One case of a suite, as its line says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Said {
    /// Its id: the claim's, `/` and its name ([`atomos_test_world::answer::case`]).
    pub(crate) id: String,
    /// `ok`, `failed` or `skipped`.
    pub(crate) verdict: Verdict,
    /// What the suite said of it, its lines joined and shortened as a
    /// command's complaint is.
    pub(crate) message: String,
    /// How long it took, as the suite says, in whole milliseconds.
    pub(crate) took: Option<u64>,
}

impl Said {
    /// The raw answer a case that passed was drawn from, said beside it as
    /// every claim that held says its own (roadmap M0.268): the report's
    /// word for it, `passed`. None for one that did not pass, whose reason
    /// says what the suite said.
    pub(crate) fn raw(&self) -> Option<super::Said> {
        (self.verdict == Verdict::Ok).then(|| super::value(Status::Passed.word()))
    }
}

/// The answer to a `command-reports` claim of `id`, where `kind` is that:
/// `fields` the report's place, then the command.
pub(super) fn about(id: &str, kind: &str, fields: &[&str]) -> Option<Answer> {
    let ("command-reports", [report, argv @ ..]) = (kind, fields) else {
        return None;
    };
    if argv.is_empty() {
        return Some(Answer::Failed(
            "a suite's claim with no command to run".to_owned(),
        ));
    }
    Some(Answer::Reported(Box::new(suite(
        id,
        Path::new(report),
        argv,
        output_of,
    ))))
}

/// The suite `argv` run, `run` running it, and its report at `report` read:
/// the claim `id`'s answer and its cases.
fn suite(
    id: &str,
    report: &Path,
    argv: &[&str],
    run: impl Fn(&[&str]) -> Result<Ran, Unran>,
) -> Suite {
    let unanswered = |why: String| Suite {
        answer: Answer::Failed(why),
        cases: Vec::new(),
    };
    // A directory not there yet holds nothing to clear: the suite may make
    // its own output folder.
    let held = match place(report) {
        Ok(held) => held,
        Err(why) => return unanswered(why),
    };
    if let Some((directory, name)) = &held
        && let Err(why) = cleared(directory, name, report)
    {
        return unanswered(why);
    }
    let ran = run(argv);
    let read = after(held, report);
    let cases = match &read {
        Ok(read) => said(id, &read.cases),
        Err(_) => Vec::new(),
    };
    // A suite's runner exits otherwise where a case failed: the report,
    // which says which, is said first, and the exit where the report holds
    // no failure or none was read.
    let answer = match (ran, &read) {
        (Err(unran), _) => Answer::from(unran),
        (Ok(ran), Ok(read)) => match judged(read, &cases) {
            failed @ Answer::Failed(_) => failed,
            _ if !ran.worked => exited(argv, &ran),
            judged => judged,
        },
        (Ok(ran), Err(_)) if !ran.worked => exited(argv, &ran),
        (Ok(_), Err(why)) => Answer::Failed(why.clone()),
    };
    Suite { answer, cases }
}

/// That the suite `argv` exited otherwise than well, as `ran` says it.
fn exited(argv: &[&str], ran: &Ran) -> Answer {
    Answer::Failed(format!(
        "{} exited with {}: {}",
        argv.join(" "),
        ran.status,
        super::complaint(ran.said.trim())
    ))
}

/// The report after the run, read where the suite left it: in the
/// directory `held` before the run, where it is there, or else -- none was
/// held, as the suite made its output folder, or the report is not in the
/// held one, as the suite removed the folder and made it anew -- in the
/// directory [`place`] holds now, walked again through no link.
fn after(held: Option<(OwnedFd, &OsStr)>, report: &Path) -> Result<Report, String> {
    let kept = held.filter(|(directory, name)| {
        !matches!(
            statat(directory, *name, AtFlags::SYMLINK_NOFOLLOW),
            Err(Errno::NOENT)
        )
    });
    match kept.map_or_else(|| place(report), |kept| Ok(Some(kept)))? {
        Some((directory, name)) => read(&directory, name, report),
        None => Err(format!("the suite wrote no report at {}", report.display())),
    }
}

/// The directory the report at `report` lies in, held, and the report's
/// name in it -- none where that directory is not there -- reached from the
/// root, or from the daemon's directory for a place not written from the
/// root, name by name, following no link anywhere on the way
/// ([`open_beneath`]), so that the daemon removes and reads in the
/// directory the claim names and nowhere a link or a rename of the suite's
/// would lead it. A place that climbs (`..`), or names no file, or a
/// directory of it that is a link or no directory, is refused.
fn place(report: &Path) -> Result<Option<(OwnedFd, &OsStr)>, String> {
    let unplaced = |why: String| {
        format!(
            "the report's place {} could not be held: {why}",
            report.display()
        )
    };
    let Some(Component::Normal(name)) = report.components().next_back() else {
        return Err(unplaced("it names no file".to_owned()));
    };
    let mut beneath = Vec::new();
    for part in report.parent().into_iter().flat_map(Path::components) {
        match part {
            Component::Normal(part) => {
                if !beneath.is_empty() {
                    beneath.push(b'/');
                }
                beneath.extend_from_slice(part.as_bytes());
            }
            Component::ParentDir => return Err(unplaced("it climbs by `..`".to_owned())),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    let start = if report.has_root() { "/" } else { "." };
    let directory = OFlags::PATH | OFlags::DIRECTORY;
    let opened = openat(CWD, start, directory, Mode::empty()).and_then(|start| {
        if beneath.is_empty() {
            Ok(start)
        } else {
            open_beneath(&start, &beneath, directory, Mode::empty())
        }
    });
    match opened {
        Ok(held) => Ok(Some((held, name))),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(unplaced(atomos_error::said(&std::io::Error::from(errno)))),
    }
}

/// The report's place made free for this run's: a file left at `name` in
/// the `held` directory removed -- a link as itself, never what it points
/// to -- nothing there left so, and anything else refused; said of the
/// report at `report`.
fn cleared(held: &OwnedFd, name: &OsStr, report: &Path) -> Result<(), String> {
    match statat(held, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(format!(
            "the report's place {} could not be looked at: {}",
            report.display(),
            atomos_error::said(&std::io::Error::from(errno))
        )),
        Ok(found)
            if matches!(
                FileType::from_raw_mode(found.st_mode),
                FileType::RegularFile | FileType::Symlink
            ) =>
        {
            unlinkat(held, name, AtFlags::empty()).map_err(|errno| {
                format!(
                    "a report left at {} could not be removed before the suite ran: {}",
                    report.display(),
                    atomos_error::said(&std::io::Error::from(errno))
                )
            })
        }
        Ok(_) => Err(format!(
            "the report's place {} holds something other than a file the suite writes",
            report.display()
        )),
    }
}

/// The report at `name` in the `held` directory -- the one at `report` --
/// read whole by what it is, or why it was not: opened never through a
/// link and without waiting on what is no file -- and, as every file is
/// opened, closed to what the daemon runs -- and held to be a file by what
/// was opened, so that nothing the suite puts in its place between a look
/// and the read is read as its report.
fn read(held: &OwnedFd, name: &OsStr, report: &Path) -> Result<Report, String> {
    let opened = openat(
        held,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    );
    let file = match opened {
        Ok(file) => std::fs::File::from(file),
        Err(Errno::NOENT) => {
            return Err(format!("the suite wrote no report at {}", report.display()));
        }
        Err(Errno::LOOP) => return Err(no_file(report)),
        Err(errno) => return Err(unread(report, &std::io::Error::from(errno))),
    };
    // What was opened is held to be a file by its own status; one whose
    // status cannot be had is none the daemon can say is a file.
    if !file.metadata().is_ok_and(|found| found.is_file()) {
        return Err(no_file(report));
    }
    let document = whole(file, report)?;
    atomos_test_record::suite::read(&document).map_err(|refusal| {
        format!(
            "the report {} was refused: {}",
            report.display(),
            atomos_error::said(&refusal)
        )
    })
}

/// The document `source` holds, read to one byte past the longest a
/// report may be -- so that the reader refuses a longer one -- or why it
/// could not be, said of the report at `report`.
fn whole(source: impl std::io::Read, report: &Path) -> Result<Vec<u8>, String> {
    let mut document = Vec::new();
    source
        .take(u64::try_from(atomos_test_record::suite::LONGEST).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut document)
        .map_err(|error| unread(report, &error))?;
    Ok(document)
}

/// That the report at `report` is no file.
fn no_file(report: &Path) -> String {
    format!(
        "the report {} is no file, as a suite writes one",
        report.display()
    )
}

/// That the report at `report` could not be read, and why.
fn unread(report: &Path, error: &std::io::Error) -> String {
    format!(
        "the report {} could not be read: {}",
        report.display(),
        atomos_error::said(error)
    )
}

/// Why a suite whose report holds no case is not asked: nothing was.
const NO_CASE: &str = "the report holds no case";

/// The longest name a case is said by, in characters: a longer one is cut
/// to it, as a line of the console holds a case's id whole.
const NAME_LONGEST: usize = 256;

/// Each case of a report as its line says it, in the report's order: a
/// name cut to [`NAME_LONGEST`], and one said again numbered by how often
/// it has been said.
fn said(id: &str, cases: &[Case]) -> Vec<Said> {
    let mut seen: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    cases
        .iter()
        .map(|case| {
            let name: String = case.name.chars().take(NAME_LONGEST).collect();
            let occurrence = seen.entry(name.clone()).or_insert(0);
            *occurrence += 1;
            Said {
                id: atomos_test_world::answer::case(id, &name, *occurrence),
                verdict: match case.outcome {
                    Status::Passed => Verdict::Ok,
                    Status::Failed => Verdict::Failed,
                    // Neither passed nor failed: not asked, as TAP and
                    // JUnit, which have no word for it, say it too.
                    Status::Skipped | Status::Other => Verdict::Skipped,
                },
                message: super::complaint(&case.message),
                took: case
                    .duration
                    .map(|took| u64::try_from(took.as_millis()).unwrap_or(u64::MAX)),
            }
        })
        .collect()
}

/// The claim's answer from a report read whole: a run the report says is
/// incomplete, or a case that failed, fails it, said with the first by its
/// name; a report that holds no case asks nothing, and is not asked
/// (decision 0277 §5).
fn judged(report: &Report, cases: &[Said]) -> Answer {
    if let Some(why) = &report.incomplete {
        return Answer::Failed(format!("the suite's report is incomplete: {why}"));
    }
    if cases.is_empty() {
        return Answer::Skipped(NO_CASE.to_owned());
    }
    // The first failed case by its name as the suite wrote it -- the id's
    // encoding keeps a line whole, a reason is said as a complaint is.
    let failed: Vec<(&Said, &Case)> = cases
        .iter()
        .zip(&report.cases)
        .filter(|(case, _)| case.verdict == Verdict::Failed)
        .collect();
    match failed.first() {
        None => Answer::Measured(format!(
            "{} cases in its {} report: {} passed, {} skipped",
            cases.len(),
            report.format.word(),
            cases
                .iter()
                .filter(|case| case.verdict == Verdict::Ok)
                .count(),
            cases
                .iter()
                .filter(|case| case.verdict == Verdict::Skipped)
                .count(),
        )),
        Some((said, case)) => Answer::Failed(format!(
            "{} of {} cases failed, the first {}{}",
            failed.len(),
            cases.len(),
            super::complaint(&case.name),
            if said.message.is_empty() {
                String::new()
            } else {
                format!(": {}", said.message)
            },
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_test_world::answer::Verdict;

    use super::super::Answer;
    use super::super::running::{Ran, Unran};
    use super::{Said, Suite, suite};

    /// A run of the suite that writes `report` to `at` and ends as `worked`
    /// says.
    fn writing(
        at: &Path,
        report: Option<&'static str>,
        worked: bool,
    ) -> impl Fn(&[&str]) -> Result<Ran, Unran> {
        let at = at.to_path_buf();
        move |_| {
            if let Some(report) = report {
                std::fs::write(&at, report).expect("the report written");
            }
            Ok(if worked {
                Ran::exited_with(0, "")
            } else {
                Ran::exited_with(1, "1 failed")
            })
        }
    }

    const TAP: &str = "TAP version 14\n1..3\nok 1 - health\nnot ok 2 - login page\n  ---\n  \
                       message: expected 200\n  duration_ms: 93\n  ...\nok 3 - slow # SKIP nightly \
                       only\n";

    #[test]
    fn each_case_of_the_report_is_said_in_its_order_and_a_failed_one_fails_the_claim() {
        // Requirement: decision 0277 §5 -- each case a sub-result
        // `tests:<name>/<case>` with its own outcome, message and duration.
        // Technique: example over a TAP 14 report holding one case of each
        // outcome. Oracle: TAP 14's meaning of `ok`, `not ok` and `# SKIP`,
        // and the line protocol's verdicts (docs/boot/testd.md).
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("suite.tap");
        let came = suite(
            "tests:suite",
            &at,
            &["pytest"],
            writing(&at, Some(TAP), false),
        );
        assert_eq!(
            came.cases,
            [
                Said {
                    id: "tests:suite/health".to_owned(),
                    verdict: Verdict::Ok,
                    message: String::new(),
                    took: None,
                },
                Said {
                    id: "tests:suite/login%20page".to_owned(),
                    verdict: Verdict::Failed,
                    message: "expected 200".to_owned(),
                    took: Some(93),
                },
                Said {
                    id: "tests:suite/slow".to_owned(),
                    verdict: Verdict::Skipped,
                    message: "nightly only".to_owned(),
                    took: None,
                },
            ]
        );
        // A failed case fails the claim, named by its first -- whether the
        // suite exited otherwise, as a runner does where a case failed, or
        // well.
        assert_eq!(
            came.answer,
            Answer::Failed("1 of 3 cases failed, the first login page: expected 200".to_owned())
        );
        let came = suite(
            "tests:suite",
            &at,
            &["pytest"],
            writing(&at, Some(TAP), true),
        );
        assert_eq!(
            came.answer,
            Answer::Failed("1 of 3 cases failed, the first login page: expected 200".to_owned())
        );
        // A suite that exits otherwise with no case failed, or with no
        // report, fails by its exit.
        for written in [Some("TAP version 14\n1..1\nok 1 - a\n"), None] {
            let came = suite(
                "tests:suite",
                &at,
                &["pytest"],
                writing(&at, written, false),
            );
            assert_eq!(
                came.answer,
                Answer::Failed("pytest exited with exit status: 1: 1 failed".to_owned())
            );
        }
        // A case whose name holds a `/` is named whole.
        let came = suite(
            "tests:suite",
            &at,
            &["pytest"],
            writing(
                &at,
                Some("TAP version 14\n1..1\nnot ok 1 - api/login\n"),
                true,
            ),
        );
        assert_eq!(
            came.answer,
            Answer::Failed("1 of 1 cases failed, the first api/login".to_owned())
        );
    }

    #[test]
    fn a_suite_holds_where_it_ended_well_and_its_report_holds_no_failed_case() {
        // Requirement: decision 0277 §5. Technique: example of the passing
        // partition, with a JUnit report (the flat variant). Oracle: the
        // Ant XSD's meaning of a `<testcase>` without `<failure>`,
        // `<error>` or `<skipped>`.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("junit.xml");
        let junit = "<testsuite name=\"a\" tests=\"2\"><testcase classname=\"api\" name=\"health\" \
                     time=\"0.012\"/><testcase name=\"b\"/></testsuite>";
        let came = suite("tests:suite", &at, &["go"], writing(&at, Some(junit), true));
        assert!(came.answer.holds(), "{:?}", came.answer);
        assert_eq!(
            came.answer.detail(),
            "2 cases in its junit report: 2 passed, 0 skipped"
        );
        assert_eq!(came.cases[0].id, "tests:suite/api.health");
        assert_eq!(came.cases[0].took, Some(12));
    }

    #[test]
    fn a_report_left_before_the_run_is_never_read_as_its() {
        // Requirement: what is read is this run's (docs/boot/testd.md,
        // `command-reports`). Technique: state -- a report there before a
        // run that writes none. Oracle: the claim's specification: a suite
        // that wrote no report fails.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("left.tap");
        std::fs::write(&at, "TAP version 14\n1..1\nok 1\n").expect("left");
        let came = suite("tests:suite", &at, &["pytest"], writing(&at, None, true));
        assert_eq!(
            came,
            Suite {
                answer: Answer::Failed(format!("the suite wrote no report at {}", at.display())),
                cases: Vec::new(),
            }
        );
        // A link left there is taken away as itself; what it points to stays.
        let kept = directory.path().join("kept");
        std::fs::write(&kept, "the person's").expect("kept");
        std::os::unix::fs::symlink(&kept, &at).expect("a link");
        let came = suite(
            "tests:suite",
            &at,
            &["pytest"],
            writing(&at, Some(TAP), true),
        );
        assert_eq!(came.cases.len(), 3);
        assert_eq!(
            std::fs::read_to_string(&kept).expect("kept"),
            "the person's"
        );
    }

    #[test]
    fn a_place_that_holds_no_file_or_a_report_refused_fails_the_claim_and_says_why() {
        // Requirement: every input read or refused (decision 0277 §5), and
        // the place a run's alone. Technique: partition over what the place
        // holds -- a directory, nothing after the run, a document no reader
        // takes, an incomplete run. Oracle: the claim's specification
        // (docs/boot/testd.md) and TAP 14's plan.
        let directory = tempfile::tempdir().expect("a directory");
        let came = suite("tests:suite", directory.path(), &["pytest"], |_| {
            panic!("never run")
        });
        let Answer::Failed(why) = came.answer else {
            panic!("a directory taken");
        };
        assert!(why.contains("holds something other than a file"), "{why}");
        let at = directory.path().join("r");
        let came = suite(
            "tests:suite",
            &at,
            &["pytest"],
            writing(&at, Some("{]"), true),
        );
        let Answer::Failed(why) = came.answer else {
            panic!("a broken report taken");
        };
        assert!(
            why.starts_with(&format!("the report {} was refused: ", at.display())),
            "{why}"
        );
        let came = suite(
            "tests:suite",
            &at,
            &["pytest"],
            writing(&at, Some("TAP version 14\n1..2\nok 1 - a\n"), true),
        );
        let Answer::Failed(why) = came.answer else {
            panic!("an incomplete run taken");
        };
        assert!(
            why.starts_with("the suite's report is incomplete: "),
            "{why}"
        );
        assert_eq!(
            came.cases.len(),
            1,
            "the cases it said are said all the same"
        );
        let came = suite("tests:suite", &at, &["pytest"], |_| {
            Err(Unran::Unstarted("no such program".to_owned()))
        });
        assert_eq!(came.answer, Answer::Failed("no such program".to_owned()));
    }

    #[test]
    fn a_name_said_twice_is_two_cases_a_long_name_is_cut_and_a_message_said_whole() {
        // Requirement: each case a result of its own, its message said as a
        // command's complaint is, never cut by a line's length (roadmap
        // M0.649). Technique: boundary -- a name repeated, a message past
        // the 240 characters a reason was once cut at. Oracle: the id's
        // specification (`atomos_test_world::answer::case`).
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("r.json");
        let long = "x".repeat(300);
        let ctrf = Box::leak(
            format!(
                "{{\"reportFormat\":\"CTRF\",\"specVersion\":\"0.4.0\",\"results\":{{\"tool\":\
                 {{\"name\":\"k6\"}},\"summary\":{{\"tests\":2,\"passed\":1,\"failed\":1,\
                 \"skipped\":0,\"pending\":0,\"other\":0,\"start\":0,\"stop\":1}},\"tests\":[\
                 {{\"name\":\"a\",\"status\":\"passed\",\"duration\":1}},\
                 {{\"name\":\"a\",\"status\":\"failed\",\"duration\":2,\"message\":\"{long}\"}}]}}}}"
            )
            .into_boxed_str(),
        );
        let came = suite("tests:suite", &at, &["k6"], writing(&at, Some(ctrf), true));
        assert_eq!(
            came.cases
                .iter()
                .map(|case| case.id.as_str())
                .collect::<Vec<_>>(),
            ["tests:suite/a", "tests:suite/a#2"]
        );
        assert_eq!(came.cases[1].message, long);
        // A name past the longest is cut to it, and two that differ only
        // past it are two cases of one name.
        let tap = Box::leak(
            format!("TAP version 14\n1..2\nok 1 - {long}a\nok 2 - {long}b\n").into_boxed_str(),
        );
        let came = suite("tests:suite", &at, &["k6"], writing(&at, Some(tap), true));
        let cut = format!("tests:suite/{}", "x".repeat(super::NAME_LONGEST));
        assert_eq!(
            came.cases
                .iter()
                .map(|case| case.id.clone())
                .collect::<Vec<_>>(),
            [cut.clone(), format!("{cut}#2")]
        );
    }

    #[test]
    fn a_suite_that_makes_its_output_folder_or_makes_it_anew_has_its_report_read() {
        // Requirement: the report read where the suite wrote it, its folder
        // the suite's to make (docs/boot/testd.md, `command-reports`).
        // Technique: partition over the report's folder -- not there before
        // the run, and removed and made anew by it, a report of an earlier
        // run left in it -- each with a report of one passed case. Oracle:
        // the specification; TAP 14's `ok`.
        const PASSED: &str = "TAP version 14\n1..1\nok 1 - it\n";
        let directory = tempfile::tempdir().expect("a directory");
        let made = directory.path().join("made");
        let report = made.join("suite.tap");
        let came = suite("tests:suite", &report, &["pytest"], |argv| {
            std::fs::create_dir(&made).expect("its folder made");
            writing(&report, Some(PASSED), true)(argv)
        });
        assert!(came.answer.holds(), "{:?}", came.answer);
        std::fs::write(&report, "not ok 1 - an earlier run's\n").expect("left");
        let came = suite("tests:suite", &report, &["pytest"], |argv| {
            std::fs::remove_dir_all(&made).expect("its folder taken away");
            std::fs::create_dir(&made).expect("and made anew");
            writing(&report, Some(PASSED), true)(argv)
        });
        assert!(came.answer.holds(), "{:?}", came.answer);
    }

    #[test]
    fn a_place_through_a_link_or_out_of_its_directory_is_refused_and_nothing_there_removed() {
        // Requirement: the report removed and read in the directory the
        // claim names alone (docs/boot/testd.md, `command-reports`).
        // Technique: partition over the path -- a directory of it a link,
        // a name of it `..` -- with what the link leads to as the breaker.
        // Oracle: the specification; a file beside the place left as it was.
        let directory = tempfile::tempdir().expect("a directory");
        let aside = directory.path().join("aside");
        std::fs::create_dir(&aside).expect("a directory");
        std::fs::write(aside.join("r.tap"), "kept").expect("a file aside");
        let through = directory.path().join("through");
        std::os::unix::fs::symlink(&aside, &through).expect("a link");
        for place in [through.join("r.tap"), aside.join("../aside/r.tap")] {
            let came = suite("tests:suite", &place, &["pytest"], |_| panic!("never run"));
            match came.answer {
                Answer::Failed(why) => assert!(why.contains("could not be held"), "{why}"),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            std::fs::read_to_string(aside.join("r.tap")).expect("still there"),
            "kept"
        );
    }

    #[test]
    fn every_way_the_report_cannot_be_had_fails_the_claim_and_says_which() {
        // Requirement: every input read or refused (decision 0277 §5), said
        // with its cause (§5d rule 39). Technique: partition over the
        // file-system errors between the place and the report -- a place
        // below a file, a place the run makes a directory, a report no one
        // may read, a directory none may remove from -- and a claim with no
        // command. Oracle: the claim's specification (docs/boot/testd.md,
        // `command-reports`) and POSIX's errors for each.
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let directory = tempfile::tempdir().expect("a directory");
        let failed = |came: Suite| match came.answer {
            Answer::Failed(why) => why,
            other => panic!("{other:?}"),
        };
        // Below a file: no directory can be held there (ENOTDIR).
        let file = directory.path().join("file");
        std::fs::write(&file, "").expect("a file");
        let why = failed(suite(
            "tests:suite",
            &file.join("r.xml"),
            &["pytest"],
            |_| panic!("never run"),
        ));
        assert!(why.contains("could not be held"), "{why}");
        // A run that makes a directory of the place, or of the place's own
        // directory a file.
        let at = directory.path().join("made");
        let why = failed(suite("tests:suite", &at, &["pytest"], |_| {
            std::fs::create_dir(&at).expect("a directory");
            Err(Unran::Unstarted("ran".to_owned()))
        }));
        assert_eq!(why, "ran", "the command's own failure first");
        std::fs::remove_dir(&at).expect("taken away");
        let kept = writing(&at, None, true);
        let why = failed(suite("tests:suite", &at, &["pytest"], |argv| {
            std::fs::create_dir(&at).expect("a directory");
            kept(argv)
        }));
        assert!(why.contains("is no file, as a suite writes one"), "{why}");
        std::fs::remove_dir(&at).expect("taken away");
        let inner = directory.path().join("inner");
        std::fs::create_dir(&inner).expect("a directory");
        let deep = inner.join("r.tap");
        // The held directory is gone by then, so the path is walked again,
        // and a file where the directory was holds no report.
        let why = failed(suite("tests:suite", &deep, &["pytest"], |argv| {
            std::fs::remove_dir(&inner).expect("taken away");
            std::fs::write(&inner, "").expect("a file in its place");
            writing(&deep, None, true)(argv)
        }));
        assert!(why.contains("could not be held"), "{why}");
        std::fs::remove_file(&inner).expect("taken away");
        // A link the run puts at the place is never followed to what it
        // names.
        let linked = directory.path().join("linked.tap");
        let named = directory.path().join("named.tap");
        std::fs::write(&named, "TAP version 14\n1..0\n").expect("named");
        let why = failed(suite("tests:suite", &linked, &["pytest"], |argv| {
            std::os::unix::fs::symlink(&named, &linked).expect("a link");
            writing(&linked, None, true)(argv)
        }));
        assert!(why.contains("is no file, as a suite writes one"), "{why}");
        // A report nobody may read, and a place none may remove from --
        // where the test runs without the privilege that reads and removes
        // whatever it likes, as the gates run it.
        let unreadable = directory.path().join("unreadable.tap");
        let why = failed(suite("tests:suite", &unreadable, &["pytest"], |argv| {
            // Written as no one may read it: its mode from the start.
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o000)
                .open(&unreadable)
                .and_then(|mut report| report.write_all(b"TAP version 14\n1..0\n"))
                .expect("the report written");
            writing(&unreadable, None, true)(argv)
        }));
        assert!(why.contains("could not be read"), "{why}");
        let closed = directory.path().join("closed");
        std::fs::create_dir(&closed).expect("a directory");
        std::fs::write(closed.join("r.tap"), "left").expect("a report left");
        let shut = atomos_testkit::read_only::ReadOnly::of([closed.clone()]).expect("shut");
        let why = failed(suite(
            "tests:suite",
            &closed.join("r.tap"),
            &["pytest"],
            |_| panic!("never run"),
        ));
        drop(shut);
        assert!(
            why.contains("could not be removed before the suite ran"),
            "{why}"
        );
        // A claim with no command to run.
        assert_eq!(
            super::about("tests:suite", "command-reports", &["/var/tmp/r.tap"]),
            Some(Answer::Failed(
                "a suite's claim with no command to run".to_owned()
            ))
        );
        assert_eq!(
            super::about("tests:suite", "command-succeeds", &["true"]),
            None
        );
    }

    #[test]
    fn a_suite_s_answer_is_said_and_each_case_on_a_line_of_its_own_after_it() {
        // Requirement: decision 0277 §5 -- each case a sub-result
        // `tests:<name>/<case>` with its own outcome, message and duration.
        // Technique: partition over a case's verdicts after a failed suite,
        // and a suite that holds. Oracle: the specification's case lines
        // (docs/boot/testd.md, "A suite's cases"), read by the line's one
        // definition (atomos_test_world::answer).
        use atomos_test_world::answer::{Answer as Line, Speaker};
        let claim = crate::claim::Claim {
            id: "area:facet".to_owned(),
            live: false,
            origin: "field:1".to_owned(),
            kind: "command-reports".to_owned(),
            fields: vec!["/var/tmp/r.tap".to_owned(), "pytest".to_owned()],
        };
        let took = std::time::Duration::from_millis(900);
        // A machine of its own hardware: no host's take is said.
        let own = crate::taken::Hosted::OwnHardware;
        let at = 1_798_134_594_000;
        // The claim's evidence, which each of its lines says: its kind, what
        // it asked, when.
        let evidenced = |line: Line| Line {
            kind: Some("command-reports".to_owned()),
            asked: Some(atomos_test_record::Said::Whole(
                "/var/tmp/r.tap\tpytest".to_owned(),
            )),
            at: Some(at),
            ..line
        };
        let case = |id: &str, verdict, message: &str, took| Said {
            id: id.to_owned(),
            verdict,
            message: message.to_owned(),
            took,
        };
        let reported = Answer::Reported(Box::new(Suite {
            answer: Answer::Failed("1 of 3 cases failed, the first b: expected 200".to_owned()),
            cases: vec![
                case("area:facet/a", Verdict::Ok, "", Some(12)),
                case("area:facet/b", Verdict::Failed, "expected 200", Some(93)),
                case("area:facet/c", Verdict::Skipped, "nightly only", None),
            ],
        }));
        assert!(!reported.holds());
        assert_eq!(reported.values(), None);
        let said = reported.line(Speaker::Machine, &claim, (None, took, at), &own);
        let read: Vec<Line> = said
            .lines()
            .map(|line| Line::read(line).expect("an answer line"))
            .collect();
        assert_eq!(
            read,
            [
                // The suite's line says how it failed, as every failed line
                // of the daemon's does (docs/boot/testd.md, `outcome=`).
                evidenced(Line {
                    reason: "1 of 3 cases failed, the first b: expected 200".to_owned(),
                    took: Some(900),
                    outcome: Some(atomos_test_world::answer::Outcome::Otherwise),
                    ..Line::new(Speaker::Machine, Verdict::Failed, "area:facet", "field:1")
                }),
                // A case that passed says its raw answer, the report's word.
                evidenced(Line {
                    took: Some(12),
                    raw: Some(atomos_test_record::Said::Whole("passed".to_owned())),
                    ..Line::new(Speaker::Machine, Verdict::Ok, "area:facet/a", "field:1")
                }),
                evidenced(Line {
                    reason: "expected 200".to_owned(),
                    took: Some(93),
                    ..Line::new(Speaker::Machine, Verdict::Failed, "area:facet/b", "field:1")
                }),
                evidenced(Line {
                    reason: "nightly only".to_owned(),
                    ..Line::new(
                        Speaker::Machine,
                        Verdict::Skipped,
                        "area:facet/c",
                        "field:1"
                    )
                }),
            ]
        );
        let measured = "1 cases in its tap report: 1 passed, 0 skipped";
        let held = Answer::Reported(Box::new(Suite {
            answer: Answer::Measured(measured.to_owned()),
            cases: Vec::new(),
        }));
        assert!(held.holds());
        assert_eq!(held.word(), "ok");
        assert_eq!(held.detail(), measured);
        // A suite that held says its own answer as its raw answer, as a
        // measurement is said.
        assert_eq!(held.raw(), Some(super::super::value(measured)));
        // A suite not asked is said `skipped`, neither a pass nor a failure.
        let unasked = Answer::Reported(Box::new(Suite {
            answer: Answer::Skipped("the report holds no case".to_owned()),
            cases: Vec::new(),
        }));
        assert!(!unasked.holds() && !unasked.fails());
        assert_eq!(unasked.values(), None);
        let read = Line::read(&unasked.line(Speaker::Machine, &claim, (None, took, at), &own))
            .expect("an answer line");
        assert_eq!(
            (read.verdict, read.reason.as_str()),
            (
                atomos_test_world::answer::Verdict::Skipped,
                "the report holds no case"
            )
        );
    }

    #[test]
    fn a_report_that_holds_no_case_is_not_asked_unless_its_suite_failed() {
        // Requirement: decision 0277 §5 as the coordinator ruled it
        // (2026-12-25): a report without a case answers `not_asked`, "the
        // report holds no case" -- a run over packages with no tests asked
        // nothing. Technique: partition over the three formats' empty
        // reports, and an exit otherwise. Oracle: TAP 14's `1..0`, CTRF's
        // empty `tests`, the Ant XSD's `testsuites` without a suite.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("r");
        for empty in [
            "TAP version 14\n1..0\n",
            "<testsuites/>",
            "{\"reportFormat\":\"CTRF\",\"specVersion\":\"0.4.0\",\"results\":{\"tool\":{\"name\":             \"go\"},\"summary\":{\"tests\":0,\"passed\":0,\"failed\":0,\"skipped\":0,\
             \"pending\":0,\"other\":0,\"start\":0,\"stop\":1},\"tests\":[]}}",
        ] {
            let came = suite("tests:suite", &at, &["go"], writing(&at, Some(empty), true));
            assert_eq!(
                came.answer,
                Answer::Skipped("the report holds no case".to_owned()),
                "{empty}"
            );
            let came = suite(
                "tests:suite",
                &at,
                &["go"],
                writing(&at, Some(empty), false),
            );
            assert_eq!(
                came.answer,
                Answer::Failed("go exited with exit status: 1: 1 failed".to_owned()),
                "{empty}"
            );
        }
    }

    #[test]
    fn a_suite_s_claim_runs_its_command_and_reads_what_it_wrote() {
        // Requirement: decision 0277 §5 -- the claim `command-reports` runs
        // the person's command and reads the report it wrote. Technique: the
        // claim asked as the daemon asks every claim, its command a program
        // of the system's that writes the report. Oracle: the claim's
        // specification (docs/boot/testd.md) and TAP 14's `ok`.
        let directory = tempfile::tempdir().expect("a directory");
        let written = directory.path().join("written.tap");
        std::fs::write(&written, "TAP version 14\n1..1\nok 1 - health\n").expect("a report");
        let at = directory.path().join("r.tap");
        let path = |path: &Path| path.to_str().expect("UTF-8").to_owned();
        let claim = crate::claim::Claim {
            id: "tests:suite".to_owned(),
            live: false,
            origin: "tests.report:9:7".to_owned(),
            kind: "command-reports".to_owned(),
            fields: vec![path(&at), "cp".to_owned(), path(&written), path(&at)],
        };
        let Answer::Reported(came) = super::super::about(&claim) else {
            panic!("a suite's answer");
        };
        assert_eq!(
            came.answer,
            Answer::Measured("1 cases in its tap report: 1 passed, 0 skipped".to_owned())
        );
        assert_eq!(came.cases[0].id, "tests:suite/health");
    }

    #[test]
    fn a_report_that_cannot_be_read_whole_says_why() {
        // Requirement: every input read or refused, said with its cause
        // (§5d rule 39). Technique: an error injected where a read of a
        // file the kernel opened fails. Oracle: the claim's specification.
        struct Failing;
        impl std::io::Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("an input/output error"))
            }
        }
        assert_eq!(
            super::whole(Failing, Path::new("/var/tmp/r.tap")),
            Err("the report /var/tmp/r.tap could not be read: an input/output error".to_owned())
        );
        assert_eq!(
            super::whole(&b"ok"[..], Path::new("/var/tmp/r.tap")),
            Ok(b"ok".to_vec())
        );
    }
}
