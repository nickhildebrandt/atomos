// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/recordingList.ts`; ported to Rust, only regular, visible files of
//! sound listed.
//!
//! The list of recordings: which files of the recordings directory it
//! lists, their order -- the newest first, by modification time
//! (upstream's `RecordingList.sortedInsert`, `src/recordingList.ts`) --
//! and which of them a search finds.
//!
//! Upstream listed every file of its directory, a text file or a
//! directory too, each with an empty waveform (the port's D9). Here only a
//! regular file whose content is sound is listed, and no hidden one: the
//! recordings directory is a folder of the person's music now (the owner's
//! answer to Q10, 2026-12-20), which a cover picture or a playlist may
//! share.
//!
//! A recording goes before the first one that is not newer than it, so a
//! recording with the time of one already listed goes before it, as
//! upstream inserts.

use atomos_matching::{Candidate, Pattern};

/// Whether a file of the recordings directory named `name`, `regular` or
/// not, whose content is of `content_type` as shared-mime-info says it, is
/// a recording the list shows: a regular file, not hidden, of an `audio/`
/// type.
#[must_use]
pub fn listed(name: &str, regular: bool, content_type: Option<&str>) -> bool {
    regular
        && !name.starts_with('.')
        && content_type.is_some_and(|content_type| content_type.starts_with("audio/"))
}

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

/// Whether a search for `query` finds the recording named `name`: the
/// name holds every word of the query, in any order, by the desktop's one
/// matching ([`atomos_matching::Pattern::contained`], decision 0205) --
/// case, accents and compatibility forms aside, as the Archive Manager's
/// filter finds; a query with no word -- empty, white space, or marks and
/// default-ignorable code points alone -- finds every recording.
#[must_use]
pub fn found(name: &str, query: &str) -> bool {
    Pattern::new(query).is_none_or(|pattern| pattern.contained(&Candidate::new(name)).is_some())
}
