// SPDX-License-Identifier: Apache-2.0

//! The deadlines the driver draws for the script and the acceptance tests
//! (decisions 0144 and 0200), a stage's history replayed against them, and
//! stage 1's figure from the runs kept since its bound stepped.

use atomos_ci::history::HEADER;
use atomos_testkit::timeout::Timeout;

use crate::common::Said;
use crate::{Fixture, PROGRAM, TOOLS};

// Requirement: decision 0144's point 4 held by one rule (decision 0200):
// the shell script's test steps and acceptance tests ask the driver for
// their deadlines, a line a name, as `deadlines_of` printed them.
// Technique: partition (measured, never measured, a misused command line,
// a history and names that cannot be read). Oracle: the decision's text
// and the script's form of the answer.
#[test]
fn the_script_s_deadlines_are_drawn_by_the_driver_s_one_rule() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("steps.tsv");
    let rows: &[u8] = b"1\tfeature\tc1\t200.0\tok\tt\t-\t-\t-\t-\n\
                        2\tfeature\tc2\t900.0\tfailed\tt\t-\t-\t-\t-\n\
                        3\tfeature\tc3\t100.0\tok\t\xff\t-\t-\t-\t-\n\
                        4\tfeature\tc4\t400.0\tok\t\xfe\t-\t-\t-\t-\n";
    std::fs::write(
        &history,
        [format!("{}\n", atomos_ci::history::HEADER).as_bytes(), rows].concat(),
    )
    .expect("written");
    let path = history.display().to_string();
    let answered = |arguments: &[&str], names: &[u8]| {
        fixture
            .command(&[&["deadlines"], arguments].concat())
            .current_dir(fixture.root())
            .stdin(names)
            .output()
            .expect("ran")
    };
    let asked = |arguments: &[&str], names: &[u8]| Said::from(answered(arguments, names));
    let said = asked(
        &[&path, "feature", "300", "1800", "ok hung"],
        b"t\nnever measured\n",
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "600\tt\n1800\tnever measured\n");
    for misused in [
        &[path.as_str(), "feature", "300"][..],
        &[path.as_str(), "feature", "five minutes", "1800", "ok"][..],
    ] {
        let said = asked(misused, b"t\n");
        assert_eq!(said.code, Some(3), "{misused:?}: {said:?}");
        assert!(said.output.is_empty(), "{said:?}");
    }
    let directory = fixture.directory.path().display().to_string();
    let said = asked(&[&directory, "feature", "300", "1800", "ok"], b"t\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
    // A name that is no UTF-8 is matched and answered by its bytes, as
    // awk matched and printed it: two such names stay two, each drawn
    // from its own runs and said as it was asked.
    let raw = answered(
        &[&path, "feature", "300", "1800", "ok"],
        b"\xff\n\xfe\n\xfd\n",
    );
    assert_eq!(raw.status.code(), Some(0), "{raw:?}");
    assert_eq!(raw.stdout, b"300\t\xff\n1200\t\xfe\n1800\t\xfd\n");
    // Names that cannot be read: a directory for standard input.
    let unread = atomos_testkit::run::command(PROGRAM)
        .args(["deadlines", &path, "feature", "300", "1800", "ok"])
        .current_dir(fixture.root())
        .stdin(std::fs::File::open(fixture.directory.path()).expect("opened"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    assert!(
        atomos_testkit::run::ended(&unread, Timeout::Answer).expect("waited"),
        "it never ended"
    );
    let said = Said::from(atomos_testkit::run::finished(unread, Timeout::Answer).expect("reaped"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the names could not be read"),
        "{said:?}"
    );
}

// Requirement: measurement 0194's replay a command (roadmap): a
// machine's stage history replayed against the deadlines the driver holds
// its jobs to, failing where one would have ended a run that passed.
// Technique: partition (bounds that hold, a passing run they would have
// ended, no history named, one that cannot be read). Oracle: the rule
// worked by hand, and the exit codes the task documents.
#[test]
fn a_stage_history_is_replayed_against_the_jobs_deadlines() {
    let fixture = Fixture::new(TOOLS);
    let healthy = fixture.directory.path().join("healthy.tsv");
    let slowed = fixture.directory.path().join("slowed.tsv");
    let fast = format!(
        "{}\n{}",
        atomos_ci::history::HEADER,
        "1\tcommit\tc1\t10.0\tok\tlint\t-\t-\t-\t-\n".repeat(5)
    );
    std::fs::write(&healthy, &fast).expect("written");
    std::fs::write(
        &slowed,
        format!("{fast}2\tcommit\tc2\t400.0\tok\tlint\t-\t-\t-\t-\n"),
    )
    .expect("written");
    let (healthy, slowed) = (healthy.display().to_string(), slowed.display().to_string());
    let said = fixture.xtask(&["deadlines", "--replay", &healthy], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        format!(
            "{healthy}\n5 stage runs replayed, 0 past their deadline, 0 of them passed\n\
             room\tlint\t30.00\n"
        )
    );
    let said = fixture.xtask(&["deadlines", "--replay", &healthy, &slowed], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output
            .contains("ended\tcommit\tlint\t400.0 s\t300 s\tok\n"),
        "{said:?}"
    );
    assert!(
        said.errors
            .contains("would have ended 1 run(s) that passed"),
        "{said:?}"
    );
    let said = fixture.xtask(&["deadlines", "--replay"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    let directory = fixture.directory.path().display().to_string();
    let said = fixture.xtask(&["deadlines", "--replay", &directory], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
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
    let committed = |message: &str, at: &str| fixture.committed_at(message, at);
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
    let said = fixture.xtask(&["stage-one", &kept], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("is not in the index"), "{said:?}");
    // The bound in the index, and no commit that wrote it.
    committed("the start", "@1000000000 +0000");
    fixture.git(&["add", "ci/budgets.tsv"]);
    let said = fixture.xtask(&["stage-one", &kept], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains(
            "no commit up to HEAD wrote stage 1's bound, the row stage-one of ci/budgets.tsv"
        ),
        "{said:?}"
    );
    committed("the bound", "@2000000000 +0000");
    let said = fixture.xtask(&["stage-one", &kept, &unkept], &[]);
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
    let said = fixture.xtask(&["stage-one", &kept, &unkept, &kept, "stages.tsv"], &[]);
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
             level and three spreads: {figure} s, {room} % of the bound left as room"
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
    let said = fixture.xtask(&["stage-one", &directory], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
}
