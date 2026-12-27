// SPDX-License-Identifier: Apache-2.0

//! The judge of a run's times end to end: a run's verdicts said and a
//! history replayed, the phase that grew named, and a record that cannot be
//! read said, its phases failing the judge.

use std::fmt::Write as _;
use std::path::PathBuf;

use crate::common::Said;
use crate::{Fixture, TOOLS};

#[test]
fn the_judge_says_a_run_s_verdicts_and_replays_a_history() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("times.tsv");
    let rows = (0..6).fold(String::new(), |mut rows, when| {
        let _ = writeln!(rows, "{when}\trelease\tc{when}\t100.0\tok\tt");
        rows
    }) + "6\trelease\tc6\t400.0\tok\tt\n";
    std::fs::write(&history, rows).expect("written");
    let path = history.display().to_string();
    let said = fixture.xtask(&["judge", "--replay", &path, "release"], &[]);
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
                .command(&["judge", &path, "release", "c7"])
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
    let said = fixture.xtask(&["judge", "--replay", &directory, "release"], &[]);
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
    let mut times = String::new();
    let mut kept = String::new();
    for when in 0..6 {
        let _ = writeln!(times, "{when}\trelease\tc{when}\t100.0\tok\tt");
        let _ = writeln!(times, "{when}\trelease\tc{when}\t100.0\tok\tmissing");
        let _ = writeln!(kept, "{when}\trelease\tc{when}\t50.0\tok\tt/build");
        let _ = writeln!(kept, "{when}\trelease\tc{when}\t40.0\tok\tt/start");
        let _ = writeln!(kept, "{when}\trelease\tc{when}\t10.0\tok\tt/other");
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
    let asked = ["judge", &path, "release", "c7", &records, &phases_file];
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
    let added: Vec<&str> = rows.lines().skip(18).collect();
    assert_eq!(
        added
            .iter()
            .map(|row| row.split_once('\t').map_or(*row, |(_, rest)| rest))
            .collect::<Vec<_>>(),
        [
            "release\tc7\t300.0\tslow\tt/build",
            "release\tc7\t45.0\tslow\tt/start",
            "release\tc7\t5.0\tslow\tt/unrecorded"
        ]
    );
    // On a tree of no name, kept as the stage keeps a time without one.
    let unnamed = ["judge", &path, "release", "-", &records, &phases_file];
    let said = judged_by(&fixture, &unnamed, b"t 345 ok\n");
    assert_eq!(said.code, Some(0), "{said:?}");
    let rows = std::fs::read_to_string(&phases).expect("kept");
    assert!(
        rows.lines()
            .last()
            .is_some_and(|row| row.ends_with("\trelease\t-\t45.0\tslow\tt/start")),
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
    let asked = ["judge", &path, "release", "c7", &records, &phases_file];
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
        &["judge", &path, "release", "c7", &records],
        b"t 100 ok\n",
    );
    assert_eq!(said.code, Some(3), "{said:?}");
    // A history of phases that cannot be read: a directory.
    let said = judged_by(
        &fixture,
        &["judge", &path, "release", "c7", &records, &records],
        b"t 100 ok\n",
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    // One that cannot be written.
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&phases, std::fs::Permissions::from_mode(0o444)).expect("set");
        let said = judged_by(&fixture, &asked, b"t 345 ok\n");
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
    let mut rows = String::new();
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
            let _ = writeln!(rows, "{when}\trelease\tc{when}\t{seconds:.1}\tok\t{test}");
        }
    }
    std::fs::write(&history, rows).expect("written");
    let path = history.display().to_string();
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
    let first = judged_by(&fixture, &["judge", &path, "release", "broken"], run);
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
            "6\trelease\tbroken\t{seconds}\t{}\t{}",
            fields[2], fields[0]
        );
    }
    std::fs::write(&history, kept).expect("written");
    let second = judged_by(&fixture, &["judge", &path, "release", "broken"], run);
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
    let mut rows = String::new();
    for when in 0..10 {
        let (seconds, work) = if when % 2 == 0 { (0.2, 1) } else { (4.1, 40) };
        let _ = writeln!(
            rows,
            "{when}\tcommit\tc{when}\t{seconds:.1}\tok\tcommit\t{seconds:.1}\t{work}"
        );
    }
    rows.push_str(
        "10\tcommit\tc10\t8.3\tok\tcommit\t8.3\t40\n\
         11\tcommit\tc10\t8.4\tok\tcommit\t8.4\t40\n\
         12\tcommit\tc12\t8.2\tok\tcommit\t8.2\t80\n\
         13\tcommit\tc13\t8.2\tok\tcommit\t8.2\t500\n",
    );
    std::fs::write(&history, rows).expect("written");
    let path = history.display().to_string();
    let said = fixture.xtask(&["judge", "--replay", &path, "commit"], &[]);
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

/// Verifies: REQ-CI-6106. Technique: partition. Oracle: specification.
// The store of the landed run's records named to the judge by the run's
// variable, which it reads itself: a test it calls slow said against it,
// here a store that holds no landed run, the verdict the judge's; no store
// named, said once beside the answer, which stays as it was; and an
// argument after the phases, which is no command line.
#[test]
fn the_judge_says_a_slow_test_against_the_landed_run_and_keeps_its_verdict() {
    let fixture = Fixture::new(TOOLS);
    let (path, phases, records) = judged_run(&fixture);
    let phases_file = phases.display().to_string();
    let store = fixture.directory.path().join("landed");
    std::fs::create_dir_all(&store).expect("an empty store");
    let store = store.display().to_string();
    let asked = ["judge", &path, "release", "c7", &records, &phases_file];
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
// kept no record says nothing and passes; the task with no verb is a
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
    let said = judged_by(&fixture, &["records", "compare", &landed, &now], b"");
    assert_eq!(said.code, Some(0), "{said:?}");
    let said = judged_by(&fixture, &["records"], b"");
    assert_eq!(said.code, Some(3), "{said:?}");
}
