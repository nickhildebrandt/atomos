// SPDX-License-Identifier: Apache-2.0

//! The compositor's word of its first frame since a mode set
//! ([`MODE_SET_SHOWN`]), read as it says it: its own share of the mode
//! set's time, said for the record of measurement 0187 beside the
//! handover the pictures judge -- on a GPU that scans out the compositor's
//! own buffer at its mode set and clears nothing, no picture between is
//! black (`desktop::handed_over_from_the_firmware`).

use std::time::Duration;

/// What the compositor says at the flip of a head's first frame after its
/// mode set, before how long after the mode set's commit returned it came,
/// rounded up, and how long the commit took: "Virtual-1 flipped to its
/// first frame since its mode set 276 ms after the mode set's commit
/// returned, which took 190 ms" -- its own share of the mode set's time,
/// said for the record of measurement 0187.
pub(crate) const MODE_SET_SHOWN: &str = " flipped to its first frame since its mode set ";

/// How long after the compositor's mode set's commit returned it showed
/// its first frame since, and how long that commit took, as it says in
/// `said` ([`MODE_SET_SHOWN`]); none where it said nothing of it.
pub(crate) fn shown_after_the_mode_set(said: &str) -> Option<(Duration, Duration)> {
    let rest = said
        .lines()
        .find_map(|line| Some(line.split_once(MODE_SET_SHOWN)?.1))?;
    let (after, rest) = rest.split_once(" ms after the mode set's commit returned, which took ")?;
    let took = rest.split_once(" ms")?.0;
    Some((
        Duration::from_millis(after.parse().ok()?),
        Duration::from_millis(took.parse().ok()?),
    ))
}

/// The compositor's own line at the flip of its first frame since its mode
/// set ([`MODE_SET_SHOWN`]), read as the record says it.
#[test]
fn the_compositor_s_word_of_its_first_frame_since_the_mode_set_is_read() {
    let said = format!(
        "[   14.700000] atomos-compositor[573]: Virtual-1{MODE_SET_SHOWN}412 ms after the mode \
         set's commit returned, which took 190 ms\n"
    );
    assert_eq!(
        shown_after_the_mode_set(&said).map(|(after, took)| (after.as_millis(), took.as_millis())),
        Some((412, 190))
    );
    assert_eq!(shown_after_the_mode_set("serving wayland-1\n"), None);
}
