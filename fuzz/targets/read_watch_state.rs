// SPDX-License-Identifier: Apache-2.0

//! The upstream watch's own state, its open work items, the days it read
//! its sources and the forges' answers it keeps, as it reads them back at
//! its next run (`atomos_watch::items::read`, `read_readings` and
//! `atomos_watch::answers::read`; roadmaps M24.9 and M22.730; §7: every
//! parser boundary): a file another run, or a person, wrote; and the tables
//! it publishes beside them, as the dashboard and the release gate read
//! them (`atomos_watch::published::read`, `read_items` and `read_sources`;
//! roadmap M0.681): a file fetched from another host.
//!
//! Each reader answers or refuses, never panics, and stops. What it answers,
//! written again by the watch's own writer, reads back the same; a published
//! table answered names no embargoed advisory's trigger, and the items a
//! published table is written of are the public ones alone. Seeds are an
//! items file, of every trigger, a file of days and a file of answers as
//! the watch writes them, a published table of items and one of sources,
//! and a line out of form.
//!
//! Checksums: none.

use atomos_watch::answers;
use atomos_watch::items::{read, read_readings, written, written_readings};
use atomos_watch::published::{self, ITEM_FORM, Items, KIND_FORM, LAG_FORM, Stamp};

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
        let public = Items::of(&listed);
        let stamp = Stamp::new(
            jiff::Timestamp::UNIX_EPOCH,
            jiff::SignedDuration::from_hours(24),
        );
        if let Ok(table) = published::items(&public, &stamp) {
            let read = published::read_items(&table).expect("a table the watch wrote reads");
            assert_eq!(read.rows.len(), public.len(), "a row an item");
            assert_eq!(read.stamp, stamp, "the stamp read as written");
        }
    }
    if let Ok(table) = published::read_items(text) {
        assert!(
            table.rows.iter().all(|(_, row)| row[4] != "embargoed"),
            "a published table read names an embargoed advisory"
        );
    }
    if let Ok(table) = published::read_sources(text) {
        let _ = published::stale(&table);
    }
    let _ = published::read(text, &ITEM_FORM);
    let _ = published::read(text, &LAG_FORM);
    let _ = published::read(text, &KIND_FORM);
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
