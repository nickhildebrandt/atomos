// SPDX-License-Identifier: Apache-2.0

//! What a run writes of itself in its events (decision 0424 point 1): it
//! opens them with what it is and closes them with its tree read again.

use atomos_testkit::run::Run;

use crate::common::Said;
use crate::{Fixture, TOOLS};

/// The events of the newest run of `fixture`, which `said` says ended 0
/// ([`newest_run_events`]).
pub(crate) fn newest_events(fixture: &Fixture, said: &Said) -> Vec<atomos_json::Value> {
    assert_eq!(said.code, Some(0), "{said:?}");
    newest_run_events(fixture)
}

/// The events of the newest run of `fixture`, however it ended: the run
/// whose events were written last. Two runs of one second are told apart
/// by their files' times, never by their directories' names: a process
/// number wraps, and a later run of the same second may have the smaller.
pub(crate) fn newest_run_events(fixture: &Fixture) -> Vec<atomos_json::Value> {
    let newest = std::fs::read_dir(fixture.directory.path().join("target/ci"))
        .expect("the runs' directory")
        .map(|entry| entry.expect("an entry").path())
        .filter_map(|run| {
            let written = std::fs::metadata(run.join("events.jsonl"))
                .and_then(|events| events.modified())
                .ok()?;
            Some((written, run))
        })
        .max()
        .expect("a run")
        .1;
    std::fs::read_to_string(newest.join("events.jsonl"))
        .expect("read")
        .lines()
        .map(|line| atomos_json::from_str(line).expect("JSON"))
        .collect()
}

// Requirement: M0.306 and decision 0424 point 1, every run opens its
// events with what it is -- the tree Git names, its tier, whether it is
// the tier's whole run, its part, the revision, the machine, its jobs --
// and closes them with its tree read again; a part's run tells the stage
// its part. Technique: state, runs on a clean tree, on one a stage changes
// beneath the run, and on one with an untracked file. Oracle: the
// decision's evidence, and `git write-tree` asked of the fixture by the
// test itself, every file staged.
#[test]
fn every_run_opens_its_events_with_what_it_is_and_closes_them_with_its_tree() {
    let fixture = Fixture::new(TOOLS);
    fixture.write(
        "ci/revision.py",
        "print('ATOMOS_COMMIT=0123abc-dirty')\nprint('ATOMOS_COMMIT_DATE=2026-12-24')\n",
    );
    // The build directory ignored, as the repository's own: the run's lock
    // is made there before the run reads its tree.
    fixture.write(".gitignore", "/target/\n");
    fixture.git(&["add", "."]);
    let written = Run::new("git")
        .args(["write-tree"])
        .current_dir(fixture.root())
        .output()
        .expect("git ran");
    assert!(written.status.success(), "{written:?}");
    let tree = String::from_utf8_lossy(&written.stdout).trim().to_owned();
    let opening = |said: &Said| newest_events(&fixture, said).swap_remove(0);
    let closing = |said: &Said| {
        let mut events = newest_events(&fixture, said);
        // The run's status ends its events, after its closing.
        assert_eq!(
            events.pop(),
            Some(atomos_json::json!({"event": "exited", "status": 0}))
        );
        events
            .into_iter()
            .rfind(|event| event["event"] == "closed")
            .expect("a closing")
    };
    let said = fixture.xtask(&["ci", "--part", "2/3", "effect"], &[]);
    assert!(said.all().contains("part=2/3 division="), "{said:?}");
    let opened = opening(&said);
    let machine = opened["machine"].clone();
    assert!(
        machine["cores"].as_u64().is_some_and(|cores| cores > 0)
            && machine["memory"].as_u64().is_some_and(|memory| memory > 0)
            && machine["key"].as_str().is_some_and(|key| !key.is_empty()),
        "{opened}"
    );
    // The jobs its tier's whole run plans there: the commit tier's, as
    // `--plan` says them.
    let planned = opened["planned"].clone();
    assert!(
        planned.as_array().is_some_and(|jobs| jobs.first()
            == Some(&atomos_json::json!("commit/messages"))
            && !jobs.contains(&atomos_json::json!("effect/legacy"))),
        "{opened}"
    );
    assert_eq!(
        opened,
        atomos_json::json!({
            "event": "opened",
            "tree": tree,
            "tier": "commit",
            "whole": false,
            "part": 2,
            "of": 3,
            "revision": "0123abc-dirty",
            "machine": machine,
            "strict": false,
            "jobs": ["effect/legacy"],
            "planned": planned,
        })
    );
    // Closed with its tree read again: the same tree.
    assert_eq!(
        closing(&said),
        atomos_json::json!({"event": "closed", "tree": tree})
    );
    // A whole run of a tier opens alike, without a part, whatever the
    // caller's environment holds.
    let said = fixture.xtask(&["ci", "effect"], &[("ATOMOS_CI_PART", "1/2")]);
    assert!(!said.all().contains("part="), "{said:?}");
    let opened = opening(&said);
    assert_eq!(
        (opened.get("part"), opened.get("of"), &opened["whole"]),
        (None, None, &atomos_json::json!(false)),
        "{opened}"
    );
    assert_eq!(closing(&said)["tree"], tree.as_str());
    let said = fixture.xtask(&["ci", "--strict", "effect"], &[]);
    assert_eq!(opening(&said)["strict"], true);
    // A stage that writes a file beneath the run: its close names the new
    // tree, which every verdict holds to the opening's.
    let said = fixture.xtask(
        &["ci", "--part", "2/3", "effect"],
        &[("FIXTURE_RESTAGE", "1")],
    );
    let (opened, closed) = (opening(&said), closing(&said));
    assert_eq!(opened["tree"], tree.as_str());
    assert_eq!(closed["event"], "closed");
    assert_ne!(closed["tree"], opened["tree"], "{closed}");
    fixture.git(&["rm", "--cached", "--quiet", "restaged.rs"]);
    std::fs::remove_file(fixture.root().join("restaged.rs")).expect("removed");
    // An untracked file is part of the tree the run gates: what `git add
    // --all` would stage.
    fixture.write("untracked.rs", "fn main() {}\n");
    let said = fixture.xtask(&["ci", "--part", "1/3", "effect"], &[]);
    assert_ne!(opening(&said)["tree"], tree.as_str(), "{said:?}");
    std::fs::remove_file(fixture.root().join("untracked.rs")).expect("removed");
    // A run whose revision is not stated opens without one: its tree is
    // what names what it ran.
    fixture.write(
        "ci/revision.py",
        "print('ATOMOS_COMMIT_DATE=2026-12-24')\nprint('X=1')\n",
    );
    let said = fixture.xtask(&["ci", "--part", "1/3", "effect"], &[]);
    assert_eq!(opening(&said).get("revision"), None, "{said:?}");
}
