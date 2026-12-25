// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-DISPLAY-10. Technique: syntax. Oracle: invariant, relation.
//!
//! The machine's monitor layouts as the compositor reads them back from
//! their file, through `atomos_monitor::layout::read` (CONTRIBUTING.md 7:
//! every parser boundary; decision 0341). What is checked: it reads or
//! refuses, never panics; what reads holds no more sets than
//! `MOST_SETS`, each set once, each layout's monitors in their set, each
//! arrangement laid out for its modes as one piece without overlaps; and
//! what reads is written again as bytes that read to the same layouts.

use atomos_monitor::arrangement::arrange;
use atomos_monitor::layout::{MOST_SETS, read};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(layouts) = read(data) else {
        return;
    };
    let remembered = layouts.remembered();
    assert!(remembered.len() <= MOST_SETS, "{} sets", remembered.len());
    for (place, one) in remembered.iter().enumerate() {
        assert!(
            remembered[..place].iter().all(|other| other.set != one.set),
            "{} twice",
            one.set
        );
        let shown = one.layout.shown();
        assert_eq!(shown.len(), one.layout.arrangement().len());
        let sizes: Vec<(u32, u32)> = shown
            .iter()
            .map(|shown| {
                assert!(shown.monitor < one.set.len(), "monitor {}", shown.monitor);
                shown
                    .rotation
                    .turned((u32::from(shown.mode.width), u32::from(shown.mode.height)))
            })
            .collect();
        if let Some(areas) = one.layout.arrangement().lay_out(&sizes) {
            assert!(arrange(&areas, 0).is_ok(), "{areas:?}");
        }
    }
    let written = layouts.write();
    assert_eq!(
        read(&written).ok().as_ref(),
        Some(&layouts),
        "written again"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_monitor_layouts: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
