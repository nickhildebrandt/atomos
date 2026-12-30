// SPDX-License-Identifier: Apache-2.0

//! A run's evidence written as the driver writes it and read back, and
//! what every verdict over runs asks of each: every form round-tripped, and
//! every red with the run that breaks it.

use std::collections::BTreeMap;

use super::{
    CARRIED, CLOSED, Closing, EXITED, Ended, Ends, Evidence, ImageRecord, OPENED, Opening, Unfound,
    Verdict, at, each_judged, exited, exited_line, gathered, read, said,
};
use crate::machine::Machine;
use crate::task::{CLASSIFIED, INCOMPLETE};

/// A machine of 64 cores and 256 GiB, as a build VM is.
fn machine() -> Machine {
    Machine {
        cores: 64,
        memory: 256 * crate::plan::GIB,
        key: "build3".to_owned(),
    }
}

/// What a whole run of the feature tier of the job `a/b` opens with, on
/// the tree `t1`.
fn opening() -> Opening {
    Opening {
        tree: "t1".to_owned(),
        tier: "feature".to_owned(),
        whole: true,
        part: None,
        of: None,
        revision: Some("c1".to_owned()),
        machine: machine(),
        strict: false,
        jobs: vec!["a/b".to_owned()],
        planned: vec!["a/b".to_owned()],
        arguments: Vec::new(),
        inputs: BTreeMap::new(),
        base: None,
    }
}

/// The evidence at `place` of `lines`, a line each.
fn evidence(place: &str, lines: &[String]) -> Evidence {
    Evidence {
        place: place.to_owned(),
        events: lines.iter().fold(String::new(), |mut events, line| {
            events.push_str(line);
            events.push('\n');
            events
        }),
        entered: Ok(Vec::new()),
    }
}

/// The lines of a run that opened with `opening`, ended `a/b` as `ended`
/// says, closed as `closing` says and exited 0.
fn lines(opening: &Opening, ended: &str, closing: &Closing) -> Vec<String> {
    vec![
        opening.line().expect("a line"),
        r#"{"event":"started","job":"a/b"}"#.to_owned(),
        format!(r#"{{"event":"ended","job":"a/b",{ended}}}"#),
        closing.line().expect("a line"),
        exited_line(0).expect("a line"),
    ]
}

/// The closing of a run that ended on its tree, `t1`.
fn tree_closing() -> Closing {
    Closing::Tree("t1".to_owned())
}

/// The verdict every verdict asks of `runs`, and how many opened.
fn judged(runs: &[Evidence]) -> (Verdict, usize) {
    let mut verdict = Verdict::default();
    let read: Vec<_> = runs
        .iter()
        .map(|run| read(run, &mut verdict.reds))
        .collect();
    let opened = each_judged(&read, &mut verdict).len();
    (verdict, opened)
}

// Requirement: decision 0424 point 1, every run opens its events with its
// tree, tier, whole run or part, revision, machine, strictness and jobs,
// and closes them with its tree read again or why not: written as one line
// each, read back as written. Technique: round trip over the forms -- a
// whole run and a part, with and without a revision; a closing with a tree
// and one with why. Oracle: the events' fields by name, and equality
// after reading.
#[test]
fn an_opening_and_a_closing_are_read_back_as_they_were_written() {
    let whole = opening();
    let line = whole.line().expect("a line");
    assert_eq!(
        line,
        "{\"event\":\"opened\",\"tree\":\"t1\",\"tier\":\"feature\",\"whole\":true,\
         \"revision\":\"c1\",\"machine\":{\"cores\":64,\"memory\":274877906944,\
         \"key\":\"build3\"},\"strict\":false,\"jobs\":[\"a/b\"],\"planned\":[\"a/b\"]}"
    );
    // What narrows a run is said where there is any.
    let narrowed = Opening {
        arguments: vec!["HEAD~1..HEAD".to_owned()],
        inputs: BTreeMap::from([("ATOMOS_FLAKES_ROUNDS".to_owned(), "1".to_owned())]),
        ..opening().based(Some("b1".to_owned()))
    };
    assert!(narrowed.line().expect("a line").ends_with(
        "\"arguments\":[\"HEAD~1..HEAD\"],\"inputs\":{\"ATOMOS_FLAKES_ROUNDS\":\"1\"},\
         \"base\":\"b1\"}"
    ));
    let part = Opening {
        whole: false,
        part: Some(2),
        of: Some(3),
        revision: None,
        ..opening()
    };
    assert_eq!(part.parted(), Some((2, 3)));
    assert_eq!(whole.parted(), None);
    for opened in [whole, part, narrowed] {
        for closing in [
            Closing::Tree("t1".to_owned()),
            Closing::Unread("git: gone".to_owned()),
        ] {
            let mut reds = Vec::new();
            let run = read(
                &evidence("run", &lines(&opened, r#""outcome":"passed""#, &closing)),
                &mut reds,
            );
            assert_eq!(reds, Vec::<String>::new());
            assert_eq!(run.opening.as_ref(), Some(&opened));
            assert_eq!(run.closed, Some(closing));
            assert_eq!(run.exited, Some(0));
            assert_eq!(
                run.ended.get("a/b"),
                Some(&Ended {
                    outcome: "passed".to_owned(),
                    why: None,
                    skips: Vec::new(),
                    classified: Vec::new(),
                })
            );
            assert!(run.started.contains("a/b"));
        }
    }
    assert_eq!(
        Closing::Tree("t1".to_owned()).line().expect("a line"),
        format!(r#"{{"event":"{CLOSED}","tree":"t1"}}"#)
    );
    assert_eq!(
        Closing::Unread("gone".to_owned()).line().expect("a line"),
        format!(r#"{{"event":"{CLOSED}","why":"gone"}}"#)
    );
    assert!(
        opening()
            .line()
            .expect("a line")
            .starts_with(&format!(r#"{{"event":"{OPENED}""#))
    );
    assert_eq!(
        exited_line(4).expect("a line"),
        format!(r#"{{"event":"{EXITED}","status":4}}"#)
    );
    // Written at the end of a run's events.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::write(directory.path().join("events.jsonl"), "{}\n").expect("written");
    exited(directory.path(), 2).expect("written");
    assert_eq!(
        std::fs::read_to_string(directory.path().join("events.jsonl")).expect("read"),
        format!("{{}}\n{}\n", exited_line(2).expect("a line"))
    );
    assert!(exited(&directory.path().join("gone"), 0).is_err());
}

// Requirement: decision 0424 point 1, a run's events end with the status
// it exited with, written by the one JSON writer and read back as written.
// Technique: round trip over the statuses -- each a landing takes, a
// failure's, a timeout's, the largest. Oracle: the status read back, and
// no red.
#[test]
fn an_exit_is_read_back_as_it_was_written() {
    for status in [0, 2, 4, 1, 124, 255] {
        let mut written = lines(&opening(), r#""outcome":"passed""#, &tree_closing());
        written.pop();
        written.push(exited_line(status).expect("a line"));
        let mut reds = Vec::new();
        assert_eq!(
            read(&evidence("run", &written), &mut reds).exited,
            Some(status)
        );
        assert_eq!(reds, Vec::<String>::new());
    }
}

// Requirement: decision 0424 point 4, the status of a verdict has one
// meaning each: 0 every job passed, 2 every failure classified, 4 a check
// did not run, 1 anything failed -- a skip outranks a classified failure,
// and a red outranks both. Technique: state transitions, one finding
// added at a time from the empty verdict. Oracle: the decision's codes and
// the end line said for each.
#[test]
fn a_verdict_s_status_moves_from_passed_to_classified_to_incomplete_to_failed() {
    let ends = Ends {
        passed: "passed",
        classified: "classified",
        incomplete: "incomplete",
        failed: "failed",
    };
    let mut verdict = Verdict::default();
    assert_eq!(verdict.status(), 0);
    assert_eq!(said(&verdict, &ends), "passed\n");
    verdict
        .classified
        .push("run: a/b: t: failed 2 of 5 runs".to_owned());
    assert_eq!(verdict.status(), CLASSIFIED);
    assert_eq!(
        said(&verdict, &ends),
        "classified: run: a/b: t: failed 2 of 5 runs\nclassified\n"
    );
    verdict.skips.push("run: a/b skipped: no vale".to_owned());
    assert_eq!(verdict.status(), INCOMPLETE);
    verdict.reds.push("run: c/d failed".to_owned());
    assert_eq!(verdict.status(), 1);
    verdict.said.push("run: the whole tier".to_owned());
    assert_eq!(
        said(&verdict, &ends),
        "run: the whole tier\nskip: run: a/b skipped: no vale\nclassified: run: a/b: t: failed 2 \
         of 5 runs\nred: run: c/d failed\nfailed\n"
    );
    // A red alone, without a skip or a classified failure, fails as well.
    let red = Verdict {
        reds: vec!["x".to_owned()],
        ..Verdict::default()
    };
    assert_eq!(
        (red.status(), said(&red, &ends)),
        (1, "red: x\nfailed\n".to_owned())
    );
}

// Requirement: decision 0424 point 1, every run must have opened, closed
// on the tree it opened on, and ended every job it planned, passed or
// skipped or failed by classified failures alone, each named. Technique:
// partition over a run's ends -- passed, skipped, classified, classified
// unnamed, failed with and without why, never ended, never started; a run
// that never opened. Oracle: each named with its run.
#[test]
fn each_run_opened_closed_on_its_tree_and_ended_every_job() {
    let tree = Closing::Tree("t1".to_owned());
    let ending = |ended: &str| evidence("run", &lines(&opening(), ended, &tree));
    let (passed, opened) = judged(&[ending(r#""outcome":"passed""#)]);
    assert_eq!((passed, opened), (Verdict::default(), 1));
    let (skipped, _) = judged(&[ending(r#""outcome":"skipped","skips":["no vale"]"#)]);
    assert_eq!(skipped.skips, ["run: a/b skipped: no vale"]);
    let (unsaid, _) = judged(&[ending(r#""outcome":"skipped""#)]);
    assert_eq!(unsaid.skips, ["run: a/b skipped"]);
    let (classified, _) = judged(&[ending(
        r#""outcome":"quarantined","classified":["t: failed 2 of 5 runs"],"skips":["no vale"]"#,
    )]);
    assert_eq!(
        (classified.classified, classified.skips, classified.reds),
        (
            vec!["run: a/b: t: failed 2 of 5 runs".to_owned()],
            vec!["run: a/b skipped: no vale".to_owned()],
            Vec::new()
        )
    );
    let (unnamed, _) = judged(&[ending(r#""outcome":"quarantined""#)]);
    assert_eq!(
        unnamed.reds,
        [
            "run: a/b failed by classified tests, and names none: a failure classified unnamed is \
          no classified failure"
        ]
    );
    let (failed, _) = judged(&[ending(r#""outcome":"failed","why":"status 1""#)]);
    assert_eq!(failed.reds, ["run: a/b failed: status 1"]);
    let (cancelled, _) = judged(&[ending(r#""outcome":"cancelled""#)]);
    assert_eq!(cancelled.reds, ["run: a/b cancelled"]);
    let opened_only = |lines: &[String]| judged(&[evidence("run", lines)]).0.reds;
    let opened = opening().line().expect("a line");
    let closed = tree.line().expect("a line");
    assert_eq!(
        opened_only(&[
            opened.clone(),
            r#"{"event":"started","job":"a/b"}"#.to_owned(),
            closed.clone(),
            exited_line(1).expect("a line"),
        ]),
        [
            "run: the run exited 1: it failed as a whole, as its summary says",
            "run: a/b started and never ended: the run was cut short"
        ]
    );
    assert_eq!(
        opened_only(&[
            opened.clone(),
            closed.clone(),
            exited_line(0).expect("a line")
        ]),
        ["run: a/b never started"]
    );
    let jobless = Opening {
        jobs: Vec::new(),
        ..opening()
    };
    assert_eq!(
        opened_only(&[
            jobless.line().expect("a line"),
            closed,
            exited_line(0).expect("a line")
        ]),
        ["run: it planned no job"]
    );
    // A run that never opened is named, and judged no further.
    let (unopened, opened) = judged(&[evidence(
        "run",
        &[r#"{"event":"started","job":"a/b"}"#.to_owned()],
    )]);
    assert_eq!(opened, 0);
    assert_eq!(
        unopened.reds,
        [
            "run: its events never open: no run of the driver's, or one cut short before its first \
          job"
        ]
    );
}

// Requirement: decision 0424 point 1, every run closes on the tree it
// opened on. Technique: partition over its closing -- none, unread, another
// tree. Oracle: each named with its run.
#[test]
fn each_run_closed_on_the_tree_it_opened_on() {
    let tree = tree_closing();
    // The closing: none, unread, another tree.
    let closing = |closing: Option<&Closing>| {
        let mut lines = lines(&opening(), r#""outcome":"passed""#, &tree);
        lines.remove(3);
        if let Some(closing) = closing {
            lines.insert(3, closing.line().expect("a line"));
        }
        judged(&[evidence("run", &lines)]).0.reds
    };
    assert_eq!(
        closing(None),
        ["run: its events end without its tree read again at its end: the run was cut short"]
    );
    assert_eq!(
        closing(Some(&Closing::Unread("git: gone".to_owned()))),
        ["run: its tree could not be read again at its end: git: gone"]
    );
    assert_eq!(
        closing(Some(&Closing::Tree("t2".to_owned()))),
        [
            "run: its tree was t1 at its start and t2 at its end: it ran a tree that changed \
          beneath it"
        ]
    );
}

// Requirement: decision 0424 point 1, every run ends its events with the
// status it exited with, said once, and a landing takes 0, 2 or 4 alone;
// each job ends once. Technique: partition over the exit -- none, twice,
// without a status, a timeout's -- and a job's end said twice. Oracle:
// each named with its run, the line where it is one.
#[test]
fn each_run_said_its_exit_once_and_ended_each_job_once() {
    let tree = Closing::Tree("t1".to_owned());
    // The exit: none said, said twice, said without a status, one a
    // landing does not take.
    let exiting = |exits: &[&str]| {
        let mut lines = lines(&opening(), r#""outcome":"passed""#, &tree);
        lines.pop();
        lines.extend(exits.iter().map(|exit| (*exit).to_owned()));
        judged(&[evidence("run", &lines)]).0.reds
    };
    assert_eq!(
        exiting(&[]),
        ["run: its events end without the status the run exited with: the run was cut short"]
    );
    assert_eq!(
        exiting(&[
            &exited_line(0).expect("a line"),
            &exited_line(1).expect("a line")
        ]),
        ["run: its events say its exit twice"]
    );
    assert_eq!(
        exiting(&[r#"{"event":"exited"}"#]),
        [
            "run: line 5 says no status",
            "run: its events end without the status the run exited with: the run was cut short"
        ]
    );
    assert_eq!(
        exiting(&[&exited_line(124).expect("a line")]),
        ["run: the run exited 124: it failed as a whole, as its summary says"]
    );
    // A job ended twice is named, whichever end stands.
    let mut twice = lines(&opening(), r#""outcome":"passed""#, &tree);
    twice.insert(
        2,
        r#"{"event":"ended","job":"a/b","outcome":"failed"}"#.to_owned(),
    );
    assert_eq!(
        judged(&[evidence("run", &twice)]).0.reds,
        ["run: a/b ends twice"]
    );
}

// Requirement: a verdict reads every place named, and says each it could
// not read with why. Technique: partition -- a run's directory, a place
// that is none. Oracle: the evidence found, and the error's words.
#[test]
fn the_runs_named_are_gathered_and_each_unread_one_said() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let run = directory.path().join("run");
    std::fs::create_dir_all(&run).expect("made");
    std::fs::write(run.join("events.jsonl"), "{}\n").expect("written");
    let missing = directory.path().join("missing");
    let (found, unread) = gathered(&[run.display().to_string(), missing.display().to_string()]);
    assert_eq!(
        found
            .iter()
            .map(|found| found.place.as_str())
            .collect::<Vec<_>>(),
        [run.display().to_string()]
    );
    assert_eq!(unread.len(), 1);
    assert!(
        unread[0].starts_with(&missing.display().to_string()),
        "{unread:?}"
    );
}

/// The record of an image `gw` that carries nothing, as a run's tests enter
/// it.
fn nothing_carried() -> atomos_concordance::Carried {
    atomos_concordance::Carried {
        image: "gw".to_owned(),
        things: Vec::new(),
        unverified: Vec::new(),
    }
}

/// Verifies: REQ-BUILD-757. Technique: partition. Oracle: specification.
///
/// A part's record of its images: each image its tests entered by its
/// file's name, in the order of the names, none where they built none,
/// and why where the run's directory of them does not read -- written as
/// one line and read back as written. The classes of the run's directory:
/// none, two images entered out of the order of their names, a file that
/// is no image.
#[test]
fn a_part_s_record_names_every_image_its_tests_entered_and_reads_back() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let run = directory.path().join("run");
    let back = |record: &ImageRecord| {
        let mut written = lines(&opening(), r#""outcome":"passed""#, &tree_closing());
        written.insert(3, record.line().expect("a line"));
        let mut reds = Vec::new();
        let read = read(&evidence("run", &written), &mut reds);
        assert_eq!(reds, Vec::<String>::new());
        read.carried
    };
    let none = ImageRecord::of(&run);
    assert_eq!(none, ImageRecord::Named(Vec::new()));
    assert_eq!(
        none.line().expect("a line"),
        format!(r#"{{"event":"{CARRIED}","images":[]}}"#)
    );
    assert_eq!(back(&none), Some(none));
    let entered = run.join(atomos_concordance::RUN_DIRECTORY);
    std::fs::create_dir_all(&entered).expect("made");
    for name in ["b2", "a1"] {
        std::fs::write(
            entered.join(format!("{name}.json")),
            nothing_carried().summary(),
        )
        .expect("entered");
    }
    let two = ImageRecord::of(&run);
    assert_eq!(
        two,
        ImageRecord::Named(vec!["a1".to_owned(), "b2".to_owned()])
    );
    assert_eq!(
        two.line().expect("a line"),
        r#"{"event":"carried","images":["a1","b2"]}"#
    );
    assert_eq!(back(&two), Some(two));
    std::fs::write(entered.join("stray"), "").expect("a stray file");
    let unread = ImageRecord::of(&run);
    assert_eq!(
        unread,
        ImageRecord::Unread(format!(
            "the run's images entered could not be read at {}: it is no image entered, whose \
             files end in .json",
            entered.join("stray").display()
        ))
    );
    assert!(
        unread
            .line()
            .expect("a line")
            .starts_with(r#"{"event":"carried","why":"the run's images"#)
    );
    assert_eq!(back(&unread), Some(unread));
}

/// Verifies: REQ-BUILD-757. Technique: partition. Oracle: specification.
///
/// A record of the images out of its form is a red, named with its line,
/// and a record named twice is one. The invalid classes: a record that
/// names neither images nor why, one that names both, one named twice.
#[test]
fn a_record_of_the_images_out_of_its_form_or_named_twice_is_a_red() {
    let mut written = lines(&opening(), r#""outcome":"passed""#, &tree_closing());
    for (at, line) in [
        r#"{"event":"carried"}"#,
        r#"{"event":"carried","images":[],"why":"both"}"#,
        r#"{"event":"carried","images":[]}"#,
        r#"{"event":"carried","images":["a1"]}"#,
    ]
    .into_iter()
    .enumerate()
    {
        written.insert(3 + at, line.to_owned());
    }
    let mut reds = Vec::new();
    let run = read(&evidence("run", &written), &mut reds);
    assert_eq!(
        reds,
        [
            "run: line 4 names no record of its images",
            "run: line 5 names no record of its images",
            "run: its events name its images' record twice"
        ]
    );
    assert_eq!(run.carried, Some(ImageRecord::Named(vec!["a1".to_owned()])));
}

/// Verifies: REQ-BUILD-757. Technique: partition. Oracle: specification.
///
/// A run's images are read beside its events, in its directory's
/// `concordance/`, wherever the events are found; or why they do not read.
/// The classes: no directory of images, one image, a file that is no
/// image.
#[test]
fn a_run_s_images_are_read_beside_its_events() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let run = directory.path().join("1-1");
    std::fs::create_dir_all(&run).expect("made");
    std::fs::write(run.join("events.jsonl"), "{}\n").expect("written");
    assert_eq!(at(&run).expect("the run").entered, Ok(Vec::new()));
    let entered = run.join(atomos_concordance::RUN_DIRECTORY);
    std::fs::create_dir_all(&entered).expect("made");
    std::fs::write(entered.join("a1.json"), nothing_carried().summary()).expect("entered");
    assert_eq!(
        at(directory.path()).expect("the run beneath").entered,
        Ok(vec![atomos_concordance::Entered {
            name: "a1".to_owned(),
            image: nothing_carried(),
        }])
    );
    std::fs::write(entered.join("stray"), "").expect("a stray file");
    assert!(
        at(&run)
            .expect("the run")
            .entered
            .is_err_and(|why| why.contains("it is no image entered")),
    );
}

// Requirement: M0.306, a verdict reads a run's directory, or the
// directory vm-gate.sh brings a gate's evidence home to, which holds
// one run. Technique: partition -- a run, one run beneath, none,
// several. Oracle: the events found, or why not.
#[test]
fn a_run_s_events_are_found_in_its_directory_or_the_one_beneath() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let home = directory.path();
    let one = home.join("one/1798083241-1");
    std::fs::create_dir_all(&one).expect("made");
    std::fs::write(one.join("events.jsonl"), "{}\n").expect("written");
    let found = at(&one).expect("the run's events");
    assert_eq!(
        (found.place, found.events),
        (one.display().to_string(), "{}\n".to_owned())
    );
    assert_eq!(
        at(&home.join("one")).expect("the run's events").place,
        one.display().to_string()
    );
    let empty = home.join("empty");
    std::fs::create_dir_all(&empty).expect("made");
    let said = |found: Result<Evidence, Unfound>| {
        found
            .map(|found| found.place)
            .map_err(|why| atomos_error::said(&why))
    };
    assert_eq!(
        said(at(&empty)),
        Err(format!("{}: no run's events are there", empty.display()))
    );
    let two = home.join("two");
    for run in ["1-1", "2-2"] {
        std::fs::create_dir_all(two.join(run)).expect("made");
        std::fs::write(two.join(run).join("events.jsonl"), "").expect("written");
    }
    assert_eq!(
        said(at(&two)),
        Err(format!(
            "{}: holds 2 runs' events; name the run: {}, {}",
            two.display(),
            two.join("1-1").display(),
            two.join("2-2").display()
        ))
    );
    assert!(
        said(at(&home.join("missing")))
            .is_err_and(|why| why.starts_with(&home.join("missing").display().to_string()))
    );
    // A run's events that cannot be read as text are named by their
    // file.
    let unreadable = home.join("unreadable");
    std::fs::create_dir_all(&unreadable).expect("made");
    std::fs::write(unreadable.join("events.jsonl"), b"\xff\n").expect("written");
    assert!(said(at(&unreadable)).is_err_and(|why| {
        why.starts_with(&format!("{}: ", unreadable.join("events.jsonl").display()))
    }),);
}

// Requirement: decision 0424 point 1, a run's opening records what
// narrows it -- the arguments its stage was handed and the inputs its jobs
// were -- and the jobs its tier's whole run plans on its machine, whatever
// it runs itself. Technique: example, a run of the commit stage over a
// range with an input handed, against one of nothing handed. Oracle: the
// plan's own arguments and inputs, and the tier's plan as `--plan` makes
// it.
#[test]
fn an_opening_records_what_narrows_its_run_and_its_tier_s_plan() {
    let asked = crate::plan::Asked {
        stages: vec![crate::model::Stage::Commit],
        messages: crate::commits::Messages::Range("HEAD~1..HEAD".to_owned()),
        ..crate::plan::Asked::default()
    };
    let inputs = crate::inputs::Inputs::of([(
        std::ffi::OsString::from("ATOMOS_FLAKES_ROUNDS"),
        std::ffi::OsString::from("1"),
    )]);
    let plan = crate::plan::plan(&asked, &machine(), inputs);
    let opening = Opening::of(&plan, "t1", None);
    assert_eq!(opening.jobs, ["commit/messages"]);
    assert_eq!(opening.arguments, ["--commits", "HEAD~1..HEAD"]);
    assert_eq!(
        opening.inputs,
        BTreeMap::from([("ATOMOS_FLAKES_ROUNDS".to_owned(), "1".to_owned())])
    );
    let tier = crate::plan::plan(
        &crate::plan::Asked::default(),
        &machine(),
        crate::inputs::Inputs::default(),
    );
    assert_eq!(
        opening.planned,
        tier.jobs
            .iter()
            .map(crate::plan::Job::id)
            .collect::<Vec<_>>()
    );
    assert!(!opening.whole && opening.planned.len() > opening.jobs.len());
    let bare = Opening::of(&tier, "t1", None);
    assert!(bare.arguments.is_empty() && bare.inputs.is_empty() && bare.whole);
}
