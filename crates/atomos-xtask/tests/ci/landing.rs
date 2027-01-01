// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask landing verify --tree TREE --onto COMMIT RUN...` as the
//! landing asks it (decision 0424 point 1): the runs' evidence read from their
//! directories as `vm-gate.sh` brings them home, and one exit code -- 0
//! proven, 2 proven with every failure classified, 1 not proven, 3 asked
//! wrongly.

use std::path::Path;

use atomos_ci::evidence::{Closing, Opening, exited_line};
use atomos_ci::machine::Machine;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use crate::PROGRAM;
use crate::common::Said;

/// The tree the runs ran, as `git rev-parse <commit>^{tree}` names it.
const TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// The verdict asked over `arguments`, the words after `landing verify`, in
/// the repository at `repository`.
fn landing_verified(repository: &Path, arguments: &[&str]) -> Said {
    Said::from(
        Run::new(PROGRAM)
            .args(["landing", "verify"].iter().chain(arguments))
            .current_dir(repository)
            .timeout(Timeout::Start)
            .output()
            .expect("the driver ran"),
    )
}

/// A repository of one commit at `root`, as the one a landing lands onto,
/// and that commit's object name.
fn landed_onto(root: &Path) -> String {
    std::fs::create_dir_all(root).expect("made");
    let git = |arguments: &[&str]| {
        let ran = Run::new("git")
            .args(arguments)
            .current_dir(root)
            .timeout(Timeout::Start)
            .output()
            .expect("git ran");
        assert!(ran.status.success(), "{ran:?}");
        String::from_utf8_lossy(&ran.stdout).trim().to_owned()
    };
    atomos_testkit::repository::made(root, &[]);
    git(&[
        "-c",
        "user.name=the test",
        "-c",
        "user.email=",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "--quiet",
        "--no-verify",
        "--allow-empty",
        "-m",
        "develop",
    ]);
    git(&["rev-parse", "HEAD"])
}

/// A whole run of the feature tier on a build VM, on [`TREE`], whose checks
/// judged the change against `base`, its every job ended as `ending` says
/// of `affected/tests` and passed otherwise, that exited `exit`, written
/// as a gate brings it home: `<under>/<name>/<run>/events.jsonl`.
fn landing_run(under: &Path, name: &str, base: &str, (ending, exit): (&str, u8)) -> String {
    let machine = Machine {
        cores: 64,
        memory: 256 << 30,
        key: "build3".to_owned(),
    };
    let plan = atomos_ci::plan::plan(
        &atomos_ci::plan::Asked {
            tier: Some(atomos_ci::landing::TIER),
            ..atomos_ci::plan::Asked::default()
        },
        &machine,
        atomos_ci::inputs::Inputs::default(),
    );
    let opening = Opening::of(&plan, TREE, Some("c1".to_owned())).based(Some(base.to_owned()));
    let mut lines = vec![opening.line().expect("a line")];
    for job in &opening.jobs {
        let end = if job == "affected/tests" {
            ending
        } else {
            r#""outcome":"passed""#
        };
        lines.push(format!(r#"{{"event":"ended","job":"{job}",{end}}}"#));
    }
    lines.push(Closing::Tree(TREE.to_owned()).line().expect("a line"));
    lines.push(exited_line(exit).expect("a line"));
    let run = under.join(name).join("1798083241-1");
    std::fs::create_dir_all(&run).expect("made");
    std::fs::write(run.join("events.jsonl"), lines.join("\n") + "\n").expect("written");
    under.join(name).display().to_string()
}

// Requirement: decision 0424 points 1 and 4, the landing's verdict is one
// exit code over the runs' evidence, asked in the repository the tree
// lands in: 0 proven, 2 every failure classified and named, 1 not proven
// with the red named -- a run judged against a base the landing brings
// among them --, 3 a tree or a commit landed onto that is no object's
// name, or no run. Technique: state over the runs handed. Oracle: the
// decision's codes and the verdict's words.
#[test]
fn the_landing_s_verdict_is_one_exit_code_over_the_runs() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let home = directory.path();
    let repository = home.join("repository");
    let onto = landed_onto(&repository);
    let verdict = |tree: &str, onto: &str, runs: &[&str]| {
        let mut words = vec!["--tree", tree, "--onto", onto];
        words.extend_from_slice(runs);
        landing_verified(&repository, &words)
    };
    let green = landing_run(home, "green", &onto, (r#""outcome":"passed""#, 0));
    let said = verdict(TREE, &onto, &[&green]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output
            .ends_with("the runs prove the tree for the feature tier: it lands\n"),
        "{said:?}"
    );
    let held = landing_run(
        home,
        "held",
        &onto,
        (
            r#""outcome":"quarantined","classified":["atomos-a t: failed 2 of 5 runs"]"#,
            2,
        ),
    );
    let said = verdict(TREE, &onto, &[&held]);
    assert_eq!(said.code, Some(2), "{said:?}");
    assert!(
        said.output.contains(&format!(
            "classified: {held}/1798083241-1: affected/tests: atomos-a t: failed 2 of 5 runs\n"
        )),
        "{said:?}"
    );
    let red = landing_run(
        home,
        "red",
        &onto,
        (r#""outcome":"failed","why":"status 1""#, 1),
    );
    let said = verdict(TREE, &onto, &[&red]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output.contains(&format!(
            "red: {red}/1798083241-1: affected/tests failed: status 1\n"
        )),
        "{said:?}"
    );
    assert!(
        said.errors
            .contains("the runs do not prove the tree: the reds above"),
        "{said:?}"
    );
    // A run judged against a commit the repository does not hold before
    // the one landed onto: not proven.
    let after = landing_run(
        home,
        "after",
        "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a",
        (r#""outcome":"passed""#, 0),
    );
    let said = verdict(TREE, &onto, &[&after]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output
            .contains("it judged less than the landing brings\n"),
        "{said:?}"
    );
    // Another tree than the runs': not proven.
    let said = verdict("0000000000000000000000000000000000000000", &onto, &[&green]);
    assert_eq!(said.code, Some(1), "{said:?}");
    // A place that holds no run: said, and not proven.
    let said = verdict(TREE, &onto, &[&green, "/nonexistent/atomos-run"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output.contains("red: /nonexistent/atomos-run: "),
        "{said:?}"
    );
    // Asked wrongly: what is missing refused by the reader, a tree or a
    // commit that is no object's full name by the verdict.
    let (onto, green) = (onto.as_str(), green.as_str());
    let misnamed = "landing verify takes the tree Git names";
    for (misused, refused) in [
        (&[][..], "cargo xtask: missing run operand"),
        (
            &["--tree", TREE, "--onto", onto][..],
            "cargo xtask: missing run operand",
        ),
        (
            &["--onto", onto, green][..],
            "cargo xtask: missing option '--tree'",
        ),
        (
            &["--tree", TREE, green][..],
            "cargo xtask: missing option '--onto'",
        ),
        (
            &["--tree", "HEAD^{tree}", "--onto", onto, green][..],
            misnamed,
        ),
        (&["--tree", TREE, "--onto", "develop", green][..], misnamed),
    ] {
        let said = landing_verified(&repository, misused);
        assert_eq!(said.code, Some(3), "{misused:?}: {said:?}");
        assert!(said.errors.contains(refused), "{misused:?}: {said:?}");
    }
}

// Requirement: decision 0424 points 3 and 5, a known red's last day is
// judged at the landing alone, by one exit code: 0 where no row past its
// day holds the landing, each such row named with why; 3 asked wrongly.
// Technique: scenario over a landing onto develop whose list holds no row,
// and the command asked without the commit it lands onto, and with a
// commit that is no object's full name. Oracle: the decision's codes and
// the judgement's words.
#[test]
fn the_landing_s_past_day_judgement_is_one_exit_code() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let repository = directory.path().join("repository");
    let onto = landed_onto(&repository);
    let overdue = |arguments: &[&str]| {
        Said::from(
            Run::new(PROGRAM)
                .args(["__overdue"].iter().chain(arguments))
                .current_dir(&repository)
                .timeout(Timeout::Start)
                .output()
                .expect("the driver ran"),
        )
    };
    let said = overdue(&["--onto", &onto, &onto]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output
            .ends_with("no row of ci/quarantine.tsv past its last day holds the landing\n"),
        "{said:?}"
    );
    let said = overdue(&[&onto]);
    assert_eq!(said.code, Some(3), "{said:?}");
    let said = overdue(&["--onto", &onto, "develop"]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.errors
            .contains("__overdue takes the landing's last commit"),
        "{said:?}"
    );
}
