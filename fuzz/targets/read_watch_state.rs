// SPDX-License-Identifier: Apache-2.0

//! The upstream watch's own state, its open work items, the days it read
//! its sources and the forges' answers it keeps, as it reads them back at
//! its next run (`atomos_ci::watch::items::read`, `read_readings` and
//! `atomos_ci::watch::answers::read`; roadmaps M24.9 and M22.730; §7: every
//! parser boundary): a file another run, or a person, wrote.
//!
//! Each reader answers or refuses, never panics, and stops. What it answers,
//! written again by the watch's own writer, reads back the same. Seeds are
//! an items file, a file of days and a file of answers as the watch writes
//! them, and a line out of form.
//!
//! Checksums: none.

use atomos_ci::watch::answers;
use atomos_ci::watch::items::{read, read_readings, written, written_readings};

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(items) = read(text) {
        let listed: Vec<_> = items.values().cloned().collect();
        assert_eq!(
            read(&written(&listed)).as_ref(),
            Ok(&items),
            "the items answered, written again, read as others"
        );
    }
    if let Ok(days) = read_readings(text) {
        assert_eq!(
            read_readings(&written_readings(&days)).as_ref(),
            Ok(&days),
            "the days answered, written again, read as others"
        );
    }
    if let Ok(kept) = answers::read(text) {
        assert_eq!(
            answers::read(&answers::written(&kept)).as_ref(),
            Ok(&kept),
            "the answers kept, written again, read as others"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
