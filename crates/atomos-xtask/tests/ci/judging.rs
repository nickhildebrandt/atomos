// SPDX-License-Identifier: Apache-2.0

//! The judge of a run's times end to end: a run's verdicts said and a
//! history replayed, the phase that grew named, and a record that cannot be
//! read said, its phases failing the judge.

use std::fmt::Write as _;
use std::path::PathBuf;

use atomos_ci::history::HEADER;
use atomos_testkit::run::Run;

use crate::common::Said;
use crate::{Fixture, TOOLS};

#[test]
fn the_judge_says_a_run_s_verdicts_and_replays_a_history() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("times.tsv");
    let rows = (0..6).fold(format!("{HEADER}\n"), |mut rows, when| {
        let _ = writeln!(rows, "{when}\trelease\tc{when}\t100.0\tok\tt\t-\t-\t-\t-");
        rows
    }) + "6\trelease\tc6\t400.0\tok\tt\t-\t-\t-\t-\n";
    std::fs::write(&history, rows).expect("written");
    let path = history.display().to_string();
    let said = fixture.xtask(&["history", "verify", "--tier", "release", &path], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    // More than twice its level once: said, no run failed (decision 0358).
    assert!(said.output.contains("slow\tc6\tt\t400 s"), "{said:?}");
    assert!(
        said.output.ends_with("0 of 7 runs would have failed\n"),
        "{said:?}"
    );
    let judged = |input: &[u8]| {
        Said::from(
            fixture
                .command(&[
                    "validate",
                    "times",
                    "--history",
                    &path,
                    "--tier",
                    "release",
                    "--tree",
                    "c7",
                ])
                .current_dir(fixture.root())
                .stdin(input)
                .output()
                .expect("ran"),
        )
    };
    let said = judged(b"t 101 ok\n");
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output.starts_with("t\tok\tok\tits level 100.0 s of 7"),
        "{said:?}"
    );
    let said = judged(b"t 101\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    let said = judged(b"t \xff ok\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the results could not be read"),
        "{said:?}"
    );
    // A history that cannot be read.
    let directory = fixture.directory.path().display().to_string();
    let said = fixture.xtask(&["history", "verify", "--tier", "release", &directory], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
}

/// A judge's history of six runs of the tests `t` and `missing`, 100 s
/// each, its history of phases -- `t`'s build 50 s, start 40 s and the rest
/// 10 s -- and the run's records: `t`'s, as the test harness writes one --
/// the test's own track, a span a phase, the test whole, and a program's
/// track, which is no phase of the test's -- `unread`'s, which is no
/// timeline, and `directory`'s, a directory in its timeline's place. The history's, the phases' and the records' paths.
fn judged_run(fixture: &Fixture) -> (String, PathBuf, String) {
    let history = fixture.directory.path().join("acceptance.tsv");
    let phases = fixture.directory.path().join("phases.tsv");
    let mut times = format!("{HEADER}\n");
    let mut kept = format!("{HEADER}\n");
    for when in 0..6 {
        let _ = writeln!(times, "{when}\trelease\tc{when}\t100.0\tok\tt\t-\t-\t-\t-");
        let _ = writeln!(
            times,
            "{when}\trelease\tc{when}\t100.0\tok\tmissing\t-\t-\t-\t-"
        );
        let _ = writeln!(
            kept,
            "{when}\trelease\tc{when}\t50.0\tok\tt/build\t-\t-\t-\t-"
        );
        let _ = writeln!(
            kept,
            "{when}\trelease\tc{when}\t40.0\tok\tt/start\t-\t-\t-\t-"
        );
        let _ = writeln!(
            kept,
            "{when}\trelease\tc{when}\t10.0\tok\tt/other\t-\t-\t-\t-"
        );
    }
    std::fs::write(&history, &times).expect("written");
    std::fs::write(&phases, &kept).expect("written");
    let records = fixture.directory.path().join("records");
    std::fs::create_dir_all(records.join("t")).expect("made");
    std::fs::write(
        records.join("t/timeline.json"),
        "[\n{\"args\":{\"name\":\"t\"},\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":1,\"tid\":1},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"t\"},\"cat\":\"build\",\"dur\":300000000,\"name\":\"1 atomos build\",\"ph\":\"X\",\"pid\":1,\"tid\":1,\"ts\":0},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"t\"},\"cat\":\"start\",\"dur\":45000000,\"name\":\"start 1 of the machine\",\"ph\":\"X\",\"pid\":1,\"tid\":1,\"ts\":300000000},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"Build gw01\"},\"cat\":\"step\",\"dur\":290000000,\"name\":\"Build OpenZFS\",\"ph\":\"X\",\"pid\":2,\"tid\":1,\"ts\":0},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"t\"},\"cat\":\"route\",\"dur\":345000000,\"name\":\"t\",\"ph\":\"X\",\"pid\":1,\"tid\":1,\"ts\":0}",
    )
    .expect("written");
    std::fs::create_dir_all(records.join("unread")).expect("made");
    std::fs::write(records.join("unread/timeline.json"), "[\n{").expect("written");
    std::fs::create_dir_all(records.join("directory/timeline.json")).expect("made");
    (
        history.display().to_string(),
        phases,
        records.display().to_string(),
    )
}

/// What the judge said, asked with `arguments` and the results `input`.
fn judged_by(fixture: &Fixture, arguments: &[&str], input: &[u8]) -> Said {
    let run = fixture.command(arguments).current_dir(fixture.root());
    Said::from(run.stdin(input).output().expect("ran"))
}

// Requirement: roadmap M0.268 -- a test the judge calls slow is said with
// the phase of it that grew, by the test's record in the run's evidence,
// and each test's phases are kept for the runs after it.
// Technique: example of a phase made slower (the build, its level 50 s,
// taking 300 s), partition of records (one there, one missing) and of the
// tree (named, none known: `-`). Oracle: the judge's rule -- the phase most
// seconds above its own level named, with both -- and the history's form
// of a row.
#[test]
fn the_judge_names_the_phase_that_grew_and_keeps_every_test_s_phases() {
    let fixture = Fixture::new(TOOLS);
    let (path, phases, records) = judged_run(&fixture);
    let phases_file = phases.display().to_string();
    let asked = [
        "validate",
        "times",
        "--history",
        &path,
        "--tier",
        "release",
        "--tree",
        "c7",
        "--records",
        &records,
        "--phases",
        &phases_file,
    ];
    // The test took 5 s more than its record holds: its phases add up to
    // its time with the rest kept as its own phase.
    let said = judged_by(&fixture, &asked, b"t 350 ok\nmissing 400 ok\n");
    assert_eq!(said.code, Some(0), "{said:?}");
    let lines: Vec<&str> = said.output.lines().collect();
    assert!(
        lines[0].starts_with("t\tslow\tslow\t")
            && lines[0].ends_with(
                "; the phase that grew the most: build, 300.0 s against its level 50.0 s"
            ),
        "{said:?}"
    );
    assert!(
        lines[1].ends_with("; it kept no record"),
        "a test that kept no record: {said:?}"
    );
    let rows = std::fs::read_to_string(&phases).expect("kept");
    // Its header and the eighteen rows before.
    let added: Vec<&str> = rows.lines().skip(19).collect();
    assert_eq!(
        added
            .iter()
            .map(|row| row.split_once('\t').map_or(*row, |(_, rest)| rest))
            .collect::<Vec<_>>(),
        [
            "release\tc7\t300.0\tslow\tt/build\t-\t-\t-\t-",
            "release\tc7\t45.0\tslow\tt/start\t-\t-\t-\t-",
            "release\tc7\t5.0\tslow\tt/unrecorded\t-\t-\t-\t-"
        ]
    );
    // On a tree of no name, kept as the stage keeps a time without one.
    let unnamed = [
        "validate",
        "times",
        "--history",
        &path,
        "--tier",
        "release",
        "--tree",
        "-",
        "--records",
        &records,
        "--phases",
        &phases_file,
    ];
    let said = judged_by(&fixture, &unnamed, b"t 345 ok\n");
    assert_eq!(said.code, Some(0), "{said:?}");
    let rows = std::fs::read_to_string(&phases).expect("kept");
    assert!(
        rows.lines()
            .last()
            .is_some_and(|row| row.ends_with("\trelease\t-\t45.0\tslow\tt/start\t-\t-\t-\t-")),
        "{rows}"
    );
}

// Requirement: roadmap M0.268, §6a -- nothing silent: a record that cannot
// be read is said beside its test, which is judged by its time alone; a
// judge that cannot read the history of phases, or keep the phases, fails
// and says which. Technique: fault injection and partition of command
// lines. Oracle: the driver's exit codes (1 a failure, 3 a misused command
// line).
#[test]
fn a_record_that_cannot_be_read_is_said_and_unkept_phases_fail_the_judge() {
    let fixture = Fixture::new(TOOLS);
    let (path, phases, records) = judged_run(&fixture);
    let phases_file = phases.display().to_string();
    let asked = [
        "validate",
        "times",
        "--history",
        &path,
        "--tier",
        "release",
        "--tree",
        "c7",
        "--records",
        &records,
        "--phases",
        &phases_file,
    ];
    let said = judged_by(&fixture, &asked, b"unread 100 ok\n");
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors.contains("unread: its record ")
            && said
                .errors
                .contains("unread/timeline.json could not be read"),
        "{said:?}"
    );
    assert!(said.output.starts_with("unread\tnew\tok\t"), "{said:?}");
    // A record that is no file: said as well, by what the system said.
    let said = judged_by(&fixture, &asked, b"directory 100 ok\n");
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors.contains("directory: its record ")
            && said
                .errors
                .contains("directory/timeline.json could not be read"),
        "{said:?}"
    );
    // A line that is no test and its seconds: the judge's to refuse.
    let said = judged_by(&fixture, &asked, b"t\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    // Records without the history of their phases is no command line.
    let said = judged_by(
        &fixture,
        &[
            "validate",
            "times",
            "--history",
            &path,
            "--tier",
            "release",
            "--tree",
            "c7",
            "--records",
            &records,
        ],
        b"t 100 ok\n",
    );
    assert_eq!(said.code, Some(3), "{said:?}");
    // A history of phases that cannot be read: a directory.
    let said = judged_by(
        &fixture,
        &[
            "validate",
            "times",
            "--history",
            &path,
            "--tier",
            "release",
            "--tree",
            "c7",
            "--records",
            &records,
            "--phases",
            &records,
        ],
        b"t 100 ok\n",
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    // One that cannot be written.
    {
        use std::os::unix::fs::PermissionsExt as _;
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the fixture's history to provoke a refusal"
        )]
        std::fs::set_permissions(&phases, std::fs::Permissions::from_mode(0o444)).expect("set");
        let said = judged_by(&fixture, &asked, b"t 345 ok\n");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens the fixture's history again"
        )]
        std::fs::set_permissions(&phases, std::fs::Permissions::from_mode(0o644)).expect("set");
        assert_eq!(said.code, Some(1), "{said:?}");
        assert!(said.errors.contains("phases.tsv"), "{said:?}");
    }
}

/// Verifies: REQ-CI-780. Technique: fault injection end to end, as a
/// stage's script keeps and judges its tests: two breakers, each judged on
/// one tree twice with its first verdict kept between -- a test of 30 s
/// made twice as slow and a little more, a test of half a second that
/// takes five -- and one test of a fifth of a second that takes 0.45 s
/// twice, inside its margin. Oracle: decision 0358 as amended on
/// 2026-12-25 (timejudges): a slower test is found by its second run on the
/// tree, and below a second only beyond its margin in seconds.
#[test]
fn a_slower_test_fails_its_second_run_and_a_short_one_only_beyond_its_margin() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("acceptance.tsv");
    let mut rows = format!("{HEADER}\n");
    for (when, (long, short, shortest)) in [
        (30.0, 0.5, 0.2),
        (29.5, 0.4, 0.2),
        (30.5, 0.5, 0.1),
        (30.0, 0.6, 0.2),
        (29.0, 0.5, 0.3),
        (31.0, 0.5, 0.2),
    ]
    .into_iter()
    .enumerate()
    {
        for (test, seconds) in [("long", long), ("short", short), ("shortest", shortest)] {
            let _ = writeln!(
                rows,
                "{when}\trelease\tc{when}\t{seconds:.1}\tok\t{test}\t-\t-\t-\t-"
            );
        }
    }
    std::fs::write(&history, rows).expect("written");
    let path = history.display().to_string();
    let broken = [
        "validate",
        "times",
        "--history",
        &path,
        "--tier",
        "release",
        "--tree",
        "broken",
    ];
    let run = b"long 61.0 ok\nshort 5.0 ok\nshortest 0.45 ok\n";
    let verdicts = |said: &Said| -> Vec<(String, String)> {
        said.output
            .lines()
            .map(|line| {
                let fields: Vec<&str> = line.split('\t').collect();
                (fields[0].to_owned(), fields[1].to_owned())
            })
            .collect()
    };
    let first = judged_by(&fixture, &broken, run);
    assert_eq!(first.code, Some(0), "{first:?}");
    assert_eq!(
        verdicts(&first),
        [
            ("long".to_owned(), "slow".to_owned()),
            ("short".to_owned(), "slow".to_owned()),
            ("shortest".to_owned(), "high".to_owned())
        ],
        "{first:?}"
    );
    // Each kept as the script keeps it: by the verdict's result, on the
    // run's tree.
    let mut kept = std::fs::read_to_string(&history).expect("read");
    for line in first.output.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let seconds = match fields[0] {
            "long" => "61.0",
            "short" => "5.0",
            _ => "0.45",
        };
        let _ = writeln!(
            kept,
            "6\trelease\tbroken\t{seconds}\t{}\t{}\t-\t-\t-\t-",
            fields[2], fields[0]
        );
    }
    std::fs::write(&history, kept).expect("written");
    let second = judged_by(&fixture, &broken, run);
    assert_eq!(second.code, Some(0), "{second:?}");
    assert_eq!(
        verdicts(&second),
        [
            ("long".to_owned(), "slow-again".to_owned()),
            ("short".to_owned(), "slow-again".to_owned()),
            ("shortest".to_owned(), "high".to_owned())
        ],
        "{second:?}"
    );
    assert!(
        second
            .output
            .contains("more than twice its level and 0.30 s above it in two runs of this tree"),
        "{second:?}"
    );
}

/// Verifies: REQ-CI-780. Technique: a replay end to end of a stage whose
/// work is counted -- runs of one commit and of forty at one time a commit,
/// a run of forty a little more than twice as long on one tree twice, a
/// run of twice as many commits as any before at twice the time, and one
/// beyond its line's reach. Oracle: roadmap M0.440 -- a stage is held to
/// what its runs took for that much work, decision 0358's rule for the same
/// work, more work than its runs did held to the line of its levels up to
/// `judge::REACH` spans of their counts above the most (1 to 80 reaching
/// 475), beyond that kept and said.
#[test]
fn a_replay_holds_a_stage_to_its_level_for_the_work_it_did() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("stages.tsv");
    let mut rows = format!("{HEADER}\n");
    for when in 0..10 {
        let (seconds, work) = if when % 2 == 0 { (0.2, 1) } else { (4.1, 40) };
        let _ = writeln!(
            rows,
            "{when}\tcommit\tc{when}\t{seconds:.1}\tok\tcommit\t{seconds:.1}\t{work}\t-\t-"
        );
    }
    rows.push_str(
        "10\tcommit\tc10\t8.3\tok\tcommit\t8.3\t40\t-\t-\n\
         11\tcommit\tc10\t8.4\tok\tcommit\t8.4\t40\t-\t-\n\
         12\tcommit\tc12\t8.2\tok\tcommit\t8.2\t80\t-\t-\n\
         13\tcommit\tc13\t8.2\tok\tcommit\t8.2\t500\t-\t-\n",
    );
    std::fs::write(&history, rows).expect("written");
    let path = history.display().to_string();
    let said = fixture.xtask(&["history", "verify", "--tier", "commit", &path], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let lines: Vec<&str> = said.output.lines().collect();
    assert_eq!(lines.len(), 3, "{said:?}");
    assert!(
        lines[0].starts_with("slow\tc10\tcommit\t8 s\tits level 4.1 s of 10 for 40 commits, +"),
        "{said:?}"
    );
    assert!(
        lines[1].starts_with("slow-again\tc10\tcommit\t8 s\tits level 4.1 s of 10 for 40 commits"),
        "{said:?}"
    );
    assert_eq!(
        lines[2],
        "judged 14: {'new': 6, 'ok': 6, 'slow': 1, 'slow-again': 1}; 1 of 14 runs would have \
         failed",
        "{said:?}"
    );
}

// Requirement: a run the shell script timed is kept by the driver, as
// every row is, in the one form its header names, the fields it does not
// measure unsaid (the coordinator's ruling on rulescost's history rows,
// 2026-12-27). Technique: state transition (no history, one row, two;
// a history of an older form left behind) and partition of command lines
// (too few arguments, seconds that are a word, not finite). Oracle: the
// header and the ten fields of the history's form, and the driver's exit
// codes (3 a misused command line).
#[test]
fn a_run_the_shell_script_timed_is_kept_as_a_row_of_the_one_form() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("machine/steps.tsv");
    let path = history.display().to_string();
    let kept = |seconds: &str, name: &str| {
        fixture.xtask(
            &[
                "history",
                "add",
                &path,
                "--tier",
                "feature",
                "--tree",
                "c1",
                "--elapsed",
                seconds,
                "--result",
                "ok",
                "--name",
                name,
            ],
            &[],
        )
    };
    let said = kept("12.34", "t");
    assert_eq!(said.code, Some(0), "{said:?}");
    let said = kept("7", "u");
    assert_eq!(said.code, Some(0), "{said:?}");
    let text = std::fs::read_to_string(&history).expect("kept");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert_eq!(lines[0], HEADER);
    for (line, (seconds, name)) in lines[1..].iter().zip([("12.3", "t"), ("7.0", "u")]) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert!(fields[0].parse::<u64>().is_ok(), "{line}");
        assert_eq!(
            fields[1..],
            ["feature", "c1", seconds, "ok", name, "-", "-", "-", "-"],
            "{line}"
        );
    }
    // A history of an older form is left behind, kept aside, and begun anew.
    let older = "1\tfeature\tc0\t1.0\tok\tt\n";
    std::fs::write(&history, older).expect("written");
    assert_eq!(kept("2", "t").code, Some(0));
    let text = std::fs::read_to_string(&history).expect("kept");
    assert!(
        text.starts_with(&format!("{HEADER}\n")) && text.lines().count() == 2,
        "{text}"
    );
    let aside: Vec<String> = std::fs::read_dir(fixture.directory.path().join("machine"))
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with("steps.tsv.left-behind-"))
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert_eq!(
        std::fs::read_to_string(fixture.directory.path().join("machine").join(&aside[0]))
            .expect("kept aside"),
        older
    );
    // What is no command line of it.
    let few = fixture.xtask(
        &[
            "history",
            "add",
            &path,
            "--tier",
            "feature",
            "--tree",
            "c1",
            "--elapsed",
            "1.0",
            "--result",
            "ok",
        ],
        &[],
    );
    assert_eq!(few.code, Some(3), "{few:?}");
    for seconds in ["long", "inf", "NaN"] {
        let said = kept(seconds, "t");
        assert_eq!(said.code, Some(3), "{seconds}: {said:?}");
    }
    assert_eq!(
        std::fs::read_to_string(&history).expect("kept"),
        text,
        "nothing kept of a misused command line"
    );
}

// Requirement: a history the judge cannot read, or `keep` cannot write,
// fails the run and names it, rather than judge without it or lose the
// row. Technique: fault-injection (the phases' history a directory; a
// history beneath a plain file). Oracle: the exit code; the path said.
#[test]
fn a_history_that_cannot_be_read_or_written_fails_the_run_naming_it() {
    let fixture = Fixture::new(TOOLS);
    let (path, phases, records) = judged_run(&fixture);
    std::fs::remove_file(&phases).expect("removed");
    std::fs::create_dir(&phases).expect("a directory in its place");
    let phases_file = phases.display().to_string();
    let said = judged_by(
        &fixture,
        &[
            "validate",
            "times",
            "--history",
            &path,
            "--tier",
            "release",
            "--tree",
            "c7",
            "--records",
            &records,
            "--phases",
            &phases_file,
        ],
        b"t 101 ok\n",
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains(&phases_file), "{said:?}");
    let plain = fixture.directory.path().join("plain");
    std::fs::write(&plain, "x").expect("written");
    let beneath = plain.join("steps.tsv").display().to_string();
    let said = fixture.xtask(
        &[
            "history",
            "add",
            &beneath,
            "--tier",
            "feature",
            "--tree",
            "c1",
            "--elapsed",
            "1",
            "--result",
            "ok",
            "--name",
            "t",
        ],
        &[],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains(&plain.display().to_string()),
        "{said:?}"
    );
}

// Requirement: where a history a task judges by was kept in an older form,
// left behind, the run says once per program that its level begins anew,
// never silently and never once a history or a row (the coordinator's
// ruling on rulescost's history rows, 2026-12-27). Technique: partition
// (the judge over two histories of an older form, its tests' and their
// phases'; the deadlines over one; the judge over histories of the one
// form). Oracle: the words the ruling asks, counted.
#[test]
fn a_judge_over_a_history_of_an_older_form_says_its_level_begins_anew_once() {
    let fixture = Fixture::new(TOOLS);
    let (path, phases, records) = judged_run(&fixture);
    let anew = |said: &Said| {
        format!("{}{}", said.output, said.errors)
            .matches("its level begins anew")
            .count()
    };
    let phases_file = phases.display().to_string();
    let asked = [
        "validate",
        "times",
        "--history",
        &path,
        "--tier",
        "release",
        "--tree",
        "c7",
        "--records",
        &records,
        "--phases",
        &phases_file,
    ];
    // Of the one form: nothing said.
    let said = judged_by(&fixture, &asked, b"t 101 ok\n");
    assert_eq!((said.code, anew(&said)), (Some(0), 0), "{said:?}");
    // Both of an older form: said once, naming both; judged as new.
    std::fs::write(&path, "1\trelease\tc1\t100.0\tok\tt\n").expect("written");
    std::fs::write(&phases, "1\trelease\tc1\t50.0\tok\tt/build\n").expect("written");
    let said = judged_by(&fixture, &asked, b"t 101 ok\n");
    assert_eq!((said.code, anew(&said)), (Some(0), 1), "{said:?}");
    assert!(
        said.errors.contains(&path) && said.errors.contains(&phases_file),
        "{said:?}"
    );
    assert!(said.output.starts_with("t\tnew\t"), "{said:?}");
    // The deadlines over the tests' history, still of the older form.
    let said = judged_by(
        &fixture,
        &[
            "__deadlines",
            "--history",
            &path,
            "--tier",
            "release",
            "--floor",
            "10",
            "--unmeasured",
            "100",
            "--counted",
            "ok",
        ],
        b"t\n",
    );
    assert_eq!((said.code, anew(&said)), (Some(0), 1), "{said:?}");
    assert!(said.output.ends_with("100\tt\n"), "{said:?}");
}

// Requirement: as above, for the acceptance runner's history of what each
// test held in memory: kept in an older form, it is left behind, and the
// runner says once that its level begins anew. Technique: example (a
// history of an older form, no test named). Oracle: the words the ruling
// asks, counted in the run's whole output.
#[test]
fn the_acceptance_runner_over_a_memory_of_an_older_form_says_its_level_begins_anew() {
    let fixture = Fixture::new(TOOLS);
    let memory = fixture.directory.path().join("memory.tsv");
    std::fs::write(&memory, "1\tfeature\tc1\t100.0\tok\tt\n").expect("written");
    let results = fixture.directory.path().join("results");
    std::fs::create_dir_all(&results).expect("made");
    let (memory, results) = (memory.display().to_string(), results.display().to_string());
    let directory = fixture.directory.path().display().to_string();
    let said = judged_by(
        &fixture,
        &[
            "__acceptance",
            &memory,
            "feature",
            "1",
            "-",
            &directory,
            "no-binary",
            &results,
        ],
        b"",
    );
    assert_eq!(
        said.all().matches("its level begins anew").count(),
        1,
        "{said:?}"
    );
    assert!(said.all().contains(&memory), "{said:?}");
}

// Requirement: a stage's level must not vanish silently: where the
// machine kept its stages' history in an older form, the run leaves it
// behind, kept aside, begins the history anew in the one form, and says
// once per program that its level begins anew (the coordinator's ruling
// on rulescost's history rows, 2026-12-27). Technique: state transition (a
// history of an older form, then the one form after the first run).
// Oracle: the words the ruling asks, counted in the run's whole output;
// the bytes kept aside; the history's header.
#[test]
fn a_run_over_a_history_of_an_older_form_says_once_that_its_level_begins_anew() {
    let fixture = Fixture::new(TOOLS);
    std::fs::create_dir_all(fixture.history()).expect("made");
    let older = "1\tfeature\ta\t1.0\tok\tclippy\t2.0\n";
    std::fs::write(fixture.history().join("stages.tsv"), older).expect("written");
    let anew = |all: &str| all.matches("its level begins anew").count();
    let said = fixture.xtask(&["test", "clippy"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(anew(&said.all()), 1, "{said:?}");
    let aside: Vec<PathBuf> = std::fs::read_dir(fixture.history())
        .expect("the history")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.file_name().is_some_and(|name| {
                name.to_string_lossy()
                    .starts_with("stages.tsv.left-behind-")
            })
        })
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert_eq!(
        std::fs::read_to_string(&aside[0]).expect("kept aside"),
        older
    );
    let kept = std::fs::read_to_string(fixture.history().join("stages.tsv")).expect("kept");
    assert!(kept.starts_with(&format!("{HEADER}\n")), "{kept}");
    // The older row is not read: the one kept is this run's alone.
    assert_eq!(fixture.kept(), [crate::row("feature", "ok", "clippy")]);
    // The next run reads the history it began: nothing more to say.
    let said = fixture.xtask(&["test", "clippy"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(anew(&said.all()), 0, "{said:?}");
}

/// A commit of the index of `fixture`, empty or not, with `message`, as
/// committed at `at`, a date git reads.
fn committed_at(fixture: &Fixture, message: &str, at: &str) {
    let said = Run::new("git")
        .args([
            "-c",
            "user.name=atomos",
            "-c",
            "user.email=",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            message,
        ])
        .env("GIT_COMMITTER_DATE", at)
        .current_dir(fixture.root())
        .output()
        .expect("git ran");
    assert!(said.status.success(), "{said:?}");
}

// Requirement: stage 1's processor figure from the machines' kept
// histories (the coordinator's brief rulescost, archreview-r65's addendum):
// the median level and three robust spreads over every whole run of the
// commit tier since the bound last stepped, with their count by machine,
// against the bound in force, and again in each band of the load a core
// the runs started under (the coordinator's rulings 2 and 8 on the
// rulescost review). Technique: partition (no bound in the index, one no
// commit wrote, runs before and after the step, a later commit of the
// comment alone, rows of another tier, stage or without a processor time,
// a history not there, one named twice, one in no machine's directory,
// one that cannot be read, no run since; a run in each band and one that
// keeps no load). Oracle: the median and spread worked by hand, the exit
// codes the task documents.
#[test]
fn stage_one_s_figure_is_drawn_from_the_runs_kept_since_its_bound_stepped() {
    let fixture = Fixture::new(TOOLS);
    let committed = |message: &str, at: &str| committed_at(&fixture, message, at);
    // Each machine's history in a directory of its name, as the driver
    // keeps them; one in none is named by its path.
    let machines = fixture.directory.path();
    std::fs::create_dir_all(machines.join("build1")).expect("made");
    let place = |history: &str| machines.join(history).display().to_string();
    let (kept, unkept) = (place("build1/stages.tsv"), place("build3/stages.tsv"));
    // Before the bound's step, and the rows the figure is not drawn from.
    let before = "1500000000\tcommit\tc0\t60.0\tok\tthe commit tier\t500.0\t-\t-\t-\n";
    let others = "4000000000\tfeature\tc1\t900.0\tok\tthe feature tier\t500.0\t-\t-\t-\n\
                  4000000000\tcommit\tc1\t30.0\tok\tlint\t20.0\t-\t-\t-\n\
                  4000000000\tcommit\tc1\t30.0\tok\tthe commit tier\t-\t-\t-\t-\n";
    std::fs::write(&kept, format!("{HEADER}\n{before}{others}")).expect("written");
    // No bound in the index.
    fixture.git(&["rm", "-q", "--cached", "ci/budgets.tsv"]);
    let said = fixture.xtask(&["history", "show", &kept], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("is not in the index"), "{said:?}");
    // The bound in the index, and no commit that wrote it.
    committed("the start", "@1000000000 +0000");
    fixture.git(&["add", "ci/budgets.tsv"]);
    let said = fixture.xtask(&["history", "show", &kept], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains(
            "no commit up to HEAD wrote stage 1's bound, the row stage-one of ci/budgets.tsv"
        ),
        "{said:?}"
    );
    committed("the bound", "@2000000000 +0000");
    let said = fixture.xtask(&["history", "show", &kept, &unkept], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("no whole run of the commit tier that says its processor time"),
        "{said:?}"
    );
    // A commit of the comment alone is no step: the run between the two
    // counts.
    let bound = std::fs::read_to_string(fixture.root().join("ci/budgets.tsv")).expect("read");
    fixture.write(
        "ci/budgets.tsv",
        &bound.replacen("# kind: data\n", "# kind: data\n# A comment more.\n", 1),
    );
    fixture.git(&["add", "ci/budgets.tsv"]);
    committed("a comment", "@3000000000 +0000");
    // Two runs kept with the machine's load a core at their start and end,
    // one whose load is unsaid.
    let runs = "2500000000\tcommit\tc2\t140.0\tok\tthe commit tier\t100.0\t-\t0.20\t1.30\n\
                4000000001\tcommit\tc3\t150.0\tslow\tthe commit tier\t120.0\t-\t1.50\t0.40\n\
                4000000002\tcommit\tc4\t145.0\tok\tthe commit tier\t110.0\t-\t-\t-\n";
    std::fs::write(&kept, format!("{HEADER}\n{before}{others}{runs}")).expect("written");
    let said = fixture.xtask(
        &["history", "show", &kept, &unkept, &kept, "stages.tsv"],
        &[],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.output.ends_with('\n'), "{said:?}");
    let lines: Vec<&str> = said.output.lines().collect();
    assert!(
        lines[0].starts_with(
            "stage 1's bound: 900 s, stepped down by M0.213; the row stage-one of ci/budgets.tsv"
        ),
        "{said:?}"
    );
    // The level 110, the distances 10, 0 and 10 whose median is 10: one
    // spread 14.826 s, the figure 154.478 s, of 900 s 82.8 % left; and
    // each band's one run its own level, no spread about it.
    let figured = |least: &str, most: &str, level: &str, spread: &str, figure: &str, room: &str| {
        format!(
            "processor: least {least} s, most {most} s; level {level} s, spread {spread} s; the \
             level and three spreads: {figure} s, {room}% of the bound left as room"
        )
    };
    assert_eq!(
        lines[1..],
        [
            "whole runs of the commit tier kept since: 3, by machine".to_owned(),
            "  build1: 3".to_owned(),
            "  build3: 0".to_owned(),
            "  stages.tsv: 0".to_owned(),
            figured("100.0", "120.0", "110.0", "14.8", "154.5", "82.8"),
            "by the machine's load a core as the run started:".to_owned(),
            format!(
                "  below 0.5 a core: 1 run(s); {}",
                figured("100.0", "100.0", "100.0", "0.0", "100.0", "88.9")
            ),
            format!(
                "  above 1 a core: 1 run(s); {}",
                figured("120.0", "120.0", "120.0", "0.0", "120.0", "86.7")
            ),
            format!(
                "  not kept: 1 run(s); {}",
                figured("110.0", "110.0", "110.0", "0.0", "110.0", "87.8")
            ),
        ],
        "{said:?}"
    );
    let directory = fixture.directory.path().display().to_string();
    let said = fixture.xtask(&["history", "show", &directory], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
}

/// Verifies: REQ-CI-6106. Technique: partition. Oracle: specification.
// The store of the landed run's records named to the judge by the run's
// variable, which it reads itself: a test it calls slow said against it,
// here a store that holds no landed run, the verdict the judge's; no store
// named, said once beside the answer, which stays as it was; and the store
// given as an operand, which the command takes none of.
#[test]
fn the_judge_says_a_slow_test_against_the_landed_run_and_keeps_its_verdict() {
    let fixture = Fixture::new(TOOLS);
    let (path, phases, records) = judged_run(&fixture);
    let phases_file = phases.display().to_string();
    let store = fixture.directory.path().join("landed");
    std::fs::create_dir_all(&store).expect("an empty store");
    let store = store.display().to_string();
    let asked = [
        "validate",
        "times",
        "--history",
        &path,
        "--tier",
        "release",
        "--tree",
        "c7",
        "--records",
        &records,
        "--phases",
        &phases_file,
    ];
    let judged = |store: Option<&str>| {
        let run = fixture.command(&asked).current_dir(fixture.root());
        let run = match store {
            Some(store) => run.env("ATOMOS_CI_LANDED_RECORDS", store),
            None => run,
        };
        Said::from(run.stdin(b"t 350 ok\n").output().expect("ran"))
    };
    let said = judged(Some(&store));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output.starts_with("t\tslow\tslow\t")
            && said.output.trim_end().ends_with(&format!(
                "; against no landed run: {store} holds 0 landed runs' records, where it keeps \
                 one: `cargo xtask records keep` keeps it"
            )),
        "{said:?}"
    );
    let unnamed = judged(None);
    assert_eq!(unnamed.code, Some(0), "{unnamed:?}");
    assert_eq!(
        Some(unnamed.output.trim_end()),
        said.output.split("; against").next(),
        "the answer as it is with no store"
    );
    assert!(
        unnamed
            .errors
            .matches("no store of the landed run's records is named (ATOMOS_CI_LANDED_RECORDS)")
            .count()
            == 1,
        "{unnamed:?}"
    );
    let mut more = asked.to_vec();
    more.push(&store);
    let said = judged_by(&fixture, &more, b"t 350 ok\n");
    assert_eq!(said.code, Some(3), "{said:?}");
}

/// Verifies: REQ-CI-6104, REQ-CI-6105. Technique: partition. Oracle: specification.
// `cargo xtask records` reached by its name: a comparison of two runs that
// kept no record says nothing and passes; the noun with no verb is a
// misused command line.
#[test]
fn the_records_task_is_reached_by_its_name() {
    let fixture = Fixture::new(TOOLS);
    let (landed, now) = (
        fixture.directory.path().join("landed"),
        fixture.directory.path().join("now"),
    );
    std::fs::create_dir_all(&landed).expect("a run of no record");
    std::fs::create_dir_all(&now).expect("a run of no record");
    let (landed, now) = (landed.display().to_string(), now.display().to_string());
    let said = judged_by(&fixture, &["records", "show", &landed, &now], b"");
    assert_eq!(said.code, Some(0), "{said:?}");
    let said = judged_by(&fixture, &["records"], b"");
    assert_eq!(said.code, Some(3), "{said:?}");
}
