// SPDX-License-Identifier: GPL-3.0-or-later

//! The CRTC's last blank, read off the card, by which a commit of the
//! cursor plane is timed: the point a move is committed alone at, and how
//! long a commit made now leads its latch. When either falls is decided
//! without the device, in [`plan`]; here the card is asked for the blank
//! it decides from.

use atomos_syscall::drm::CrtcId;

use super::super::Card;
use super::plan;

/// The point before the latch after `now_us` at which the cursor plane on
/// the CRTC `crtc` of the device `card`, refreshing every `interval_us`
/// with blanks of `vblank_us` (`refresh`), is committed alone, from the
/// CRTC's last blank ([`plan::deadline`]): none where that point has
/// passed, or the CRTC cannot say its blank, and the plane is committed at
/// once.
pub(super) fn point(
    card: &impl Card,
    crtc: CrtcId,
    now_us: i64,
    refresh: (i64, i64),
) -> Option<i64> {
    let blank = card.crtc_sequence(crtc).ok().filter(|blank| blank.active)?;
    let (interval_us, vblank_us) = refresh;
    plan::deadline(now_us, blank.time_ns / 1_000, interval_us, vblank_us)
}

/// How long before the latch after `now_us` of the CRTC `crtc` of the
/// device `card`, refreshing every `interval_us` with blanks of
/// `vblank_us` (`refresh`), it is: a commit made now is taken there, if
/// it is in time ([`plan::latch_after`]); none where the CRTC cannot say
/// its blank.
pub(super) fn lead(
    card: &impl Card,
    crtc: CrtcId,
    now_us: i64,
    refresh: (i64, i64),
) -> Option<i64> {
    let blank = card.crtc_sequence(crtc).ok().filter(|blank| blank.active)?;
    let (interval_us, vblank_us) = refresh;
    Some(
        plan::latch_after(now_us, blank.time_ns / 1_000, interval_us, vblank_us)
            .saturating_sub(now_us),
    )
}
