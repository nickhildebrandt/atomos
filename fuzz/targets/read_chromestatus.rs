// SPDX-License-Identifier: Apache-2.0

//! chromestatus.com's answers, as the upstream watch reads them for the
//! conditions it watches (`atomos_ci::watch::browsers`'s `feature::read`,
//! `search::read` and `schedule::read`; roadmap M24.85; §7: every parser
//! boundary): a feature's entry, a search and the schedule of Chrome's
//! milestones, each behind the line chromestatus writes before an answer.
//!
//! Each reader answers or refuses, never panics, and stops; of what the
//! entry's reader answers, the first milestone is the least its platforms
//! name. One target feeds the three readers, as chromestatus's answers
//! share their form and their seeds. Seeds are an entry enabled by
//! default, a proposed one, a search and two schedules, as chromestatus
//! served them on 2026-12-29 (the entries and the search reduced to the
//! fields read).
//!
//! Checksums: none.

use atomos_ci::watch::browsers::{feature, schedule, search};

fn exercise(data: &[u8]) {
    if let Ok(feature) = feature::read(data) {
        let named: Vec<u32> = feature
            .milestones
            .iter()
            .filter_map(|(_, milestone)| *milestone)
            .collect();
        assert!(
            feature.first_milestone().is_none_or(
                |first| named.contains(&first) && named.iter().all(|other| first <= *other)
            ),
            "a first milestone the platforms do not name first"
        );
    }
    let _ = search::read(data);
    let _ = schedule::read(data);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
