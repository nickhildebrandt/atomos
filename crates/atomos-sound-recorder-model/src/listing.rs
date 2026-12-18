// SPDX-License-Identifier: GPL-3.0-or-later

//! The order of the list of recordings: the newest first, by modification
//! time (upstream's `RecordingList.sortedInsert`, `src/recordingList.ts`).
//!
//! A recording goes before the first one that is not newer than it, so a
//! recording with the time of one already listed goes before it, as
//! upstream inserts.

/// Where a recording modified at `time` goes in a list whose times, newest
/// first, are `times`.
pub fn place(times: impl IntoIterator<Item = i64>, time: i64) -> u32 {
    let mut place: u32 = 0;
    for listed in times {
        if listed <= time {
            break;
        }
        // A list model counts its items in a `u32`: no list is longer.
        place = place.saturating_add(1);
    }
    place
}
