// SPDX-License-Identifier: Apache-2.0

//! The shell's overview, opened and searched as a person does: Super, a
//! name's keys, and the search given its time to answer -- one way, and
//! one set of times, for every claim that opens something by its name
//! (`files-resize`'s folder) --; or opened, and an item of its dock
//! clicked by the placing pointer (the apps of `app-starts` and
//! `app-memory`, [`crate::dock`]).
//!
//! The search's answer has no event of its own: what a person types into
//! it, and what it answered, stays out of the logs. Its wait lies before
//! any figure's clock starts -- a settling time, never part of a figure --
//! and what proves the search right is what Return then opens.

use std::time::Duration;

use atomos_syscall::uinput::KEY_LEFT_META;

use crate::injection::{self, Placing, Typing};

/// How long the overview is given to open and take the keyboard: its
/// windows' passage (250 ms, `ANIMATION_TIME`) and as long again.
pub const OVERVIEW: Duration = Duration::from_millis(500);

/// How long the search is given to answer after the name's last key: the
/// shell's deadline for its providers, a second, Files' own walk bounded
/// below it (400 ms, its provider's `BUDGET`), and half a second for the
/// shell's pause before it asks and its drawing of the answer.
pub const SEARCHED: Duration = Duration::from_millis(1_500);

/// How long the overview is given to open before its dock is clicked: its
/// surface mapped under the pointer and its dock's items drawn on a loaded
/// machine -- a guest's first click at half a second opened nothing
/// (2026-12-29) --, as long as the search is given; a settling time before
/// the clock, never part of a figure.
pub const DOCK_SHOWN: Duration = Duration::from_millis(1_500);

/// How long the placing pointer rests before its button is pressed, and the
/// button is held: the testkit's pace of a click (`atomos_testkit_machines::screen`),
/// so that the toolkit reads the pointer's motion, then a press and a
/// release of its own.
pub const POINTED: Duration = Duration::from_millis(40);

/// How long a key is held, and the pause after it is let go: the app takes
/// each before the next, so that no client's queue is filled.
pub const STROKE: Duration = Duration::from_millis(2);

/// A key pressed, or let go.
pub type Stroke = (u16, bool);

/// The keys `held` held while `key` is pressed and let go, then let go in
/// the other order.
#[must_use]
pub fn tapped(held: &[u16], key: u16) -> Vec<Stroke> {
    let mut strokes: Vec<Stroke> = held.iter().map(|&code| (code, true)).collect();
    strokes.extend([(key, true), (key, false)]);
    strokes.extend(held.iter().rev().map(|&code| (code, false)));
    strokes
}

/// `strokes` pressed in order, a [`STROKE`] after each, up to the first
/// refused.
///
/// # Errors
///
/// The first press refused.
pub fn pressed(drive: &mut impl Typing, strokes: &[Stroke]) -> Result<(), injection::Error> {
    for &(code, down) in strokes {
        drive.press(code, down)?;
        drive.pause(STROKE);
    }
    Ok(())
}

/// The overview opened by Super, `keys` typed into its search, each
/// pressed and let go, and the search given [`SEARCHED`] to answer: what
/// Return opens next is its first row.
///
/// # Errors
///
/// The first press refused.
pub fn searched(drive: &mut impl Typing, keys: &[u16]) -> Result<(), injection::Error> {
    pressed(drive, &tapped(&[], KEY_LEFT_META))?;
    drive.pause(OVERVIEW);
    let typed: Vec<Stroke> = keys
        .iter()
        .flat_map(|&code| [(code, true), (code, false)])
        .collect();
    pressed(drive, &typed)?;
    drive.pause(SEARCHED);
    Ok(())
}

/// The overview opened by Super and given `shown` to open -- [`DOCK_SHOWN`]
/// for a measured start --, and the placing pointer put on the logical
/// pixel `x`, `y` -- a dock item's centre --, resting [`POINTED`] there:
/// what a click there opens next is that item's app. The pointer comes from the row above, so that it moves
/// even where it rests already -- the kernel passes on no absolute value
/// that did not change, and a pointer that does not move is over whatever
/// it entered last, not over the overview that opened beneath it.
///
/// # Errors
///
/// The first press or placing refused.
pub fn docked(
    drive: &mut (impl Typing + Placing),
    (x, y): (i32, i32),
    shown: Duration,
) -> Result<(), injection::Error> {
    pressed(drive, &tapped(&[], KEY_LEFT_META))?;
    drive.pause(shown);
    drive.place(x, y.saturating_sub(1))?;
    drive.pause(POINTED);
    drive.place(x, y)?;
    drive.pause(POINTED);
    Ok(())
}

/// The placing pointer put on the logical pixel `x`, `y` -- an empty point
/// of the overview's windows' area -- and clicked there after [`POINTED`]:
/// an open overview leaves, as the compositor has a click on no window
/// leave it (`desktop/overview.rs`); an empty desktop takes nothing.
///
/// # Errors
///
/// The first placing or press refused.
pub fn emptied(drive: &mut impl Placing, (x, y): (i32, i32)) -> Result<(), injection::Error> {
    drive.place(x, y)?;
    drive.pause(POINTED);
    clicked(drive)
}

/// The placing pointer's button pressed and held [`POINTED`], then let go
/// where it is, a [`STROKE`] after.
///
/// # Errors
///
/// The first press refused.
pub fn clicked(drive: &mut impl Placing) -> Result<(), injection::Error> {
    drive.hold(true)?;
    drive.pause(POINTED);
    drive.hold(false)?;
    drive.pause(STROKE);
    Ok(())
}
