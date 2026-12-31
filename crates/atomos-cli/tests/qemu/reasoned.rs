// SPDX-License-Identifier: Apache-2.0

//! Why each step of a build ran (Q-312), as the build says it and as its
//! record keeps it (REQ-ENGINE-12): a machine built in a store of its own,
//! built again with nothing changed, again with the file it copies changed,
//! and again `--fresh`. Each time the summary's "Why steps ran" and the
//! record's `ran_because` are held to the reasons the specification gives,
//! row for row and step for step -- so the two say one thing.

use std::path::Path;

use atomos_testkit_machines::qemu::workspace;

use crate::acceptance::building::atomos_build;
use crate::acceptance::reproducible::{archive_state, record_of};
use crate::common::summary::report_line;

/// The machine, which copies a file of its project's into its image.
const REASONED: &str = "data/machines/reasoned/reasoned.atomos.yaml";

/// The file it copies, in the copy of its project a build makes, and the
/// summary of the step that copies it.
const COPIED: (&str, &str) = ("projects/reasoned/motd", "Copy file: ./motd to /etc/motd");

/// Why a step ran: as the record writes it, and as the build says it --
/// each written here from the specification (docs/build/manifest.md,
/// `steps`; the manual's "Why steps ran"), never from the code.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reason {
    recorded: atomos_json::Value,
    said: String,
}

impl Reason {
    /// No build was recorded where this one is.
    fn first_build() -> Self {
        Self {
            recorded: atomos_json::json!("first_build"),
            said: "no build here before".to_owned(),
        }
    }

    /// A step that installs packages ran before it.
    fn after_packages() -> Self {
        Self {
            recorded: atomos_json::json!("after_packages"),
            said: "a step that installs packages ran before it".to_owned(),
        }
    }

    /// The step itself changed.
    fn step_changed() -> Self {
        Self {
            recorded: atomos_json::json!("step_changed"),
            said: "the step changed".to_owned(),
        }
    }

    /// The step `step` before it changed.
    fn built_on_changed(step: &str) -> Self {
        Self {
            recorded: atomos_json::json!({"built_on_changed": {"step": step}}),
            said: format!("built on \"{step}\", which changed"),
        }
    }

    /// The build was told `--fresh`.
    fn unasked() -> Self {
        Self {
            recorded: atomos_json::json!("unasked"),
            said: "--fresh: the cache was not asked".to_owned(),
        }
    }
}

/// `atomos build` of [`REASONED`] at `at`, with `more` on its command line:
/// what it said, and the record it wrote.
fn reasoned_build(at: &Path, more: &[&str]) -> (String, atomos_json::Value) {
    let out = atomos_build(at, REASONED, None)
        .args(more)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the build failed:\n{said}");
    (said, record_of(at))
}

/// Each step of `record` by its summary.
fn summaries(record: &atomos_json::Value) -> Vec<String> {
    (record["steps"].as_array().expect("its steps"))
        .iter()
        .map(|step| step["summary"].as_str().expect("a summary").to_owned())
        .collect()
}

/// That the build which said `said` and wrote `record` ran exactly the steps
/// `expected` gives a reason, for that reason -- the record's `ran_because`
/// beside `from_cache`, step for step, and the summary's "Why steps ran",
/// each run of steps with one reason a row of its first step, how many more
/// and the reason; and that it says how many steps ran.
fn held_to_its_reasons(said: &str, record: &atomos_json::Value, expected: &[Option<Reason>]) {
    let steps = record["steps"].as_array().expect("its steps");
    assert_eq!(steps.len(), expected.len(), "{steps:#?}");
    for (step, reason) in steps.iter().zip(expected) {
        assert_eq!(
            (step["from_cache"].clone(), step.get("ran_because").cloned()),
            (
                atomos_json::json!(reason.is_none()),
                reason.as_ref().map(|reason| reason.recorded.clone())
            ),
            "{step:#}"
        );
    }
    let ran = expected.iter().flatten().count();
    assert_eq!(
        report_line(said, "Steps"),
        format!("{ran} run, {} from the cache", expected.len() - ran)
    );
    let mut rows: Vec<(usize, &Reason, usize)> = Vec::new();
    for (place, reason) in expected.iter().enumerate() {
        let Some(reason) = reason else {
            continue;
        };
        match rows.last_mut() {
            Some((first, last, more)) if *last == reason && *first + *more + 1 == place => {
                *more += 1;
            }
            _ => rows.push((place, reason, 0)),
        }
    }
    assert_eq!(said.contains("Why steps ran"), !rows.is_empty(), "{said}");
    let summaries = summaries(record);
    for (first, reason, more) in rows {
        let label = match more {
            0 => summaries[first].clone(),
            more => format!("{}, and {more} more", summaries[first]),
        };
        assert_eq!(report_line(said, &label), reason.said, "{said}");
    }
}

/// Verifies: REQ-ENGINE-12, REQ-ENGINE-2. Technique: state-transition --
/// no build before, the same build again, the step that copies a file
/// changed, and a build told to be fresh. Oracle: specification (Q-312: the
/// reasons as the manual's "Why steps ran" and docs/build/manifest.md's
/// `steps` name them).
#[test]
fn a_build_says_why_each_step_ran_and_its_record_keeps_the_same() {
    let at = workspace();
    let at = at.directory("reasoned");

    // The first build here: its first step lays the root from packages,
    // and every step after it runs on the tree that step made.
    let (said, first) = reasoned_build(&at, &[]);
    let steps = summaries(&first);
    let cold: Vec<Option<Reason>> = (0..steps.len())
        .map(|place| match place {
            0 => Some(Reason::first_build()),
            _ => Some(Reason::after_packages()),
        })
        .collect();
    held_to_its_reasons(&said, &first, &cold);

    // The same again: every step from the cache, and nothing said of why.
    let (said, again) = reasoned_build(&at, &[]);
    assert_eq!(
        archive_state(&again),
        archive_state(&first),
        "the project's lock list holds the archive's state for every build after the first"
    );
    held_to_its_reasons(&said, &again, &vec![None; steps.len()]);

    // The file it copies changed: that step changed, each after it is
    // built on it, and each before it comes from the cache.
    let copying = steps
        .iter()
        .position(|step| step == COPIED.1)
        .unwrap_or_else(|| panic!("no step {:?}: {steps:#?}", COPIED.1));
    std::fs::write(at.join(COPIED.0), "Another day's words.\n").expect("the file changed");
    let (said, changed) = reasoned_build(&at, &[]);
    let copied: Vec<Option<Reason>> = (0..steps.len())
        .map(|place| match place.cmp(&copying) {
            std::cmp::Ordering::Less => None,
            std::cmp::Ordering::Equal => Some(Reason::step_changed()),
            std::cmp::Ordering::Greater => Some(Reason::built_on_changed(COPIED.1)),
        })
        .collect();
    held_to_its_reasons(&said, &changed, &copied);

    // Fresh: the cache not asked for any step.
    let (said, fresh) = reasoned_build(&at, &["--fresh"]);
    held_to_its_reasons(&said, &fresh, &vec![Some(Reason::unasked()); steps.len()]);
}
