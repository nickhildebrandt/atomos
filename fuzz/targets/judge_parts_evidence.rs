// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-757. Technique: syntax, property. Oracle: invariant.
//! The evidence of a stage's parts as `cargo xtask parts verdict` judges it
//! (roadmap M0.306 and M15.150): each part's run's events, a line of JSON
//! each, and its record of the images its tests built, what each image
//! carries as its run's directory holds it (decision 0318). The input is up
//! to four runs, a NUL between two; in each, its events and then each image
//! it entered, the ASCII record separator (0x1e) before each, named by its
//! place among them. A run's evidence is brought home from the build VM it
//! ran on, written there by the driver and the tests it ran. Whatever it
//! is, the verdict says each red, fails exactly where it names one, ends as
//! its status says, says what the parts' images carry, and is the same
//! judged again; an image that does not read is a red of its run's record.
//! Its seeds are two parts each of one image of one build, and the same
//! with a planted second build.
//!
//! Checksums: none.

use atomos_ci::evidence::{Evidence, said};
use atomos_ci::partition::{ENDS, judged};
use atomos_concordance::{Carried, Entered};

/// The most runs an input is read as.
const RUNS: usize = 4;

/// The tree of the checkout the runs are judged in.
const TREE: &str = "t1";

fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let runs: Vec<Evidence> = text
        .split('\0')
        .take(RUNS)
        .enumerate()
        .map(|(index, run)| {
            let mut pieces = run.split('\u{1e}');
            let events = pieces.next().unwrap_or_default().to_owned();
            let entered = pieces
                .enumerate()
                .map(|(place, summary)| {
                    Carried::read_summary(summary)
                        .map(|image| Entered {
                            name: place.to_string(),
                            image,
                        })
                        .map_err(|unread| atomos_error::said(&unread))
                })
                .collect::<Result<Vec<_>, _>>();
            Evidence {
                place: format!("run{index}"),
                events,
                entered,
            }
        })
        .collect();
    let verdict = judged(&runs, TREE);
    assert_eq!(
        verdict.status() == 1,
        !verdict.reds.is_empty(),
        "a verdict that fails without a red, or names one and passes"
    );
    let words = said(&verdict, &ENDS);
    let end = match verdict.status() {
        0 => ENDS.passed,
        atomos_ci::task::CLASSIFIED => ENDS.classified,
        atomos_ci::task::INCOMPLETE => ENDS.incomplete,
        _ => ENDS.failed,
    };
    assert!(
        words.ends_with(&format!("{end}\n")),
        "a verdict said otherwise than it ends"
    );
    assert!(
        verdict
            .said
            .iter()
            .any(|line| line.starts_with("the images: ")),
        "a verdict that says nothing of the parts' images"
    );
    if runs.iter().any(|run| run.entered.is_err()) {
        assert_eq!(verdict.status(), 1, "a record that does not read passed");
    }
    assert_eq!(
        judged(&runs, TREE),
        verdict,
        "the same evidence judged twice apart"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
