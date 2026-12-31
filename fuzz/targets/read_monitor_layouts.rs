// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-DISPLAY-10. Technique: syntax. Oracle: invariant, relation.
//!
//! A person's monitor layouts, or the machine's last used, as the
//! compositor reads them back from their file -- one form for both --,
//! through `atomos_monitor::layout::read` (CONTRIBUTING.md 7: every parser
//! boundary; decision 0341 as the owner's D-20261224-1344 amends it). What
//! is checked: it reads or refuses, never panics; what reads holds no more
//! sets than `MOST_SETS`, each set once, each of the ranks of arrangement
//! from 0 to the last once, each layout's monitors in their set, each at a
//! scale its mode allows, its primary one of them, each arrangement laid
//! out at those scales as one piece without overlaps; and what reads is
//! written again as bytes that read to the same layouts.
//!
//! A monitor's scale is from 120 to 480 120ths. Its seed is a set of the
//! panel and a monitor with its primary, as the writer writes it. A
//! person's file is written by the person's own programs, which can write
//! their state; the machine's by another person's compositor, whose layout
//! the login daemon keeps as the machine's last (M22.757), and by whoever
//! could write the machine's state, or a disk that lost a write.
//!
//! Checksums: none.

use atomos_monitor::arrangement::arrange;
use atomos_monitor::layout::{MOST_SETS, read};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(layouts) = read(data) else {
        return;
    };
    let remembered = layouts.remembered();
    assert!(remembered.len() <= MOST_SETS, "{} sets", remembered.len());
    let mut ranks: Vec<usize> = remembered.iter().map(|one| one.arranged).collect();
    ranks.sort_unstable();
    assert!(
        ranks.iter().copied().eq(0..remembered.len()),
        "ranks {ranks:?}"
    );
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
                shown.logical().expect("a scale its mode allows")
            })
            .collect();
        if let Some(primary) = one.layout.primary() {
            assert!(
                shown.iter().any(|shown| shown.monitor == primary),
                "primary {primary}"
            );
        }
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
