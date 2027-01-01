// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/wayland/meta-wayland-touch.c`; read in behaviour and written anew, no
//! code of Mutter's.
//!
//! A touch screen's points: each goes to the surface it went down on, as
//! Mutter's `MetaWaylandTouch` sends it, to its up, wherever it moves; the
//! first of them does what a first button's press does before its client
//! hears it -- the window under it focused and raised, a popup's grab
//! ended where it is outside the grabbing client, the overview's own
//! answered where nothing of the shell's is under it, nothing outside the
//! protected dialog's question --, and none of them moves the pointer.
//!
//! **The desktop's swipe.** Three fingers or more, on the desktop of a
//! session unlocked with no question shown, that move further than
//! [`SWIPE_THRESHOLD`] from where one went down, are the desktop's: every
//! client touched is told its points were cancelled, and none hears of a
//! point again until every finger is up -- gnome-shell's
//! `TouchSwipeGesture` of `GESTURE_FINGER_COUNT` fingers, which Clutter
//! takes from the clients once it passes a threshold; the threshold's 8
//! pixels are atomos's own (decision 0116). What acts on the
//! swipe -- the workspaces and the overview -- is roadmap M22.7's, as it is
//! for a touchpad's swipe ([`crate::input::is_desktop_gesture`]); until it
//! is built, such a swipe moves nothing.

use atomos_wayland::compositor::root_of;
use atomos_wayland::serial::Serial;
use atomos_wayland_server::Resource as _;

use super::pointer::BUTTON_LEFT;
use super::prompt::takes_pointer;
use super::responsiveness::Awaited;
use super::{Desktop, Ground, Press};
use crate::input::DESKTOP_SWIPE_FINGERS;

/// How far, in logical pixels, one of the fingers of a swipe moves before
/// the desktop takes it: 8 pixels, atomos's own choice (decision 0116),
/// few enough that a swipe meant starts at once and enough that fingers
/// landing a little apart start none -- the distance at which GTK 4 makes
/// a press a drag.
pub const SWIPE_THRESHOLD: f64 = 8.0;

/// A point down on the touch screen.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Down {
    /// Its number.
    point: i32,
    /// Where it went down, in the logical space.
    at: (f64, f64),
    /// The serial its client was told it went down with; none where no
    /// client was told.
    told: Option<Serial>,
}

/// The points down, and whether the desktop took them.
#[derive(Debug, Default)]
pub(super) struct Touching {
    points: Vec<Down>,
    /// Whether the points down are the desktop's swipe: none reaches a
    /// client until every finger is up.
    taken: bool,
}

/// Whether fingers `down` at their places, with the finger `point` now at
/// `at`, are a swipe the desktop takes: [`DESKTOP_SWIPE_FINGERS`] or more,
/// and that finger moved past [`SWIPE_THRESHOLD`] from where it went down.
fn is_desktop_swipe(down: &[Down], point: i32, at: (f64, f64)) -> bool {
    down.len() >= usize::try_from(DESKTOP_SWIPE_FINGERS).unwrap_or(usize::MAX)
        && down
            .iter()
            .find(|held| held.point == point)
            .is_some_and(|held| {
                // Squared, as libm's `hypot` would link a library the
                // compositor needs nowhere else (tests/linked.rs).
                let (dx, dy) = (at.0 - held.at.0, at.1 - held.at.1);
                dx * dx + dy * dy > SWIPE_THRESHOLD * SWIPE_THRESHOLD
            })
}

impl Desktop {
    /// Whether the seat has a touch screen: clients are told the seat's
    /// capability; gone, its points are cancelled.
    pub fn set_touchscreen(&mut self, present: bool) {
        if !present {
            self.touch_cancel();
        }
        self.seat.set_touch(present);
    }

    /// The point `point` went down at `time` at `x`, `y` of the logical
    /// space: the first of the points does what a first press does, and
    /// the point goes to the surface under it, where one takes it.
    pub fn touch_down(&mut self, time: u32, point: i32, x: f64, y: f64) {
        if self.touching.points.iter().any(|held| held.point == point) {
            return;
        }
        let first = self.touching.points.is_empty();
        let mut told = None;
        if !self.touching.taken && !self.away && (!first || !self.first_touch(x, y)) {
            told = self.touch_to_client(time, point, x, y);
        }
        self.touching.points.push(Down {
            point,
            at: (x, y),
            told,
        });
    }

    /// What the first point down at `x`, `y` does before its client hears
    /// of it; whether it is the compositor's alone.
    pub(super) fn first_touch(&mut self, x: f64, y: f64) -> bool {
        let picked = self.pick(x, y);
        if picked.is_none() && self.is_prompting() {
            return true;
        }
        if let Some(client) = self.grab_client()
            && picked
                .as_ref()
                .and_then(|(surface, ..)| surface.client())
                .is_none_or(|its| its.id() != client)
        {
            self.pressed = None;
            self.dismiss_popups();
            return true;
        }
        if picked.is_none() && self.management.overview.shown {
            self.overview_press(BUTTON_LEFT, x, y);
            return true;
        }
        // The window under it, where it is one -- not a popup, nor one of
        // the shell's own --, focused and raised.
        let window = picked
            .as_ref()
            .map(|(surface, ..)| root_of(surface).id())
            .filter(|root| {
                self.index_of(root)
                    .is_some_and(|index| self.windows[index].part.is_none())
            });
        if let Some(root) = window {
            self.focus(&root, Ground::Input);
        }
        false
    }

    /// The point `point` at `x`, `y` told to the client of the surface under
    /// it, where one takes it -- while a popup's grab is held, the grabbing
    /// client's alone --; the serial it was told with.
    fn touch_to_client(&mut self, time: u32, point: i32, x: f64, y: f64) -> Option<Serial> {
        let (surface, local_x, local_y) = self.pick(x, y)?;
        // While a popup's grab is held, the grabbing client's alone.
        let client = surface
            .client()
            .map(|client| client.id())
            .filter(|client| {
                self.grab_client()
                    .is_none_or(|grabbing| grabbing == *client)
            })?;
        let serial = self
            .seat
            .touch_down(time, point, &surface, local_x, local_y)?;
        self.want_answer(client.clone(), Awaited::Press);
        self.pressed = Some(Press {
            serial,
            released: None,
            client,
            // Judged by the keyboard's focus, which the touch gave the
            // window it went down on.
            button: false,
        });
        Some(serial)
    }

    /// The point `point` moved at `time` to `x`, `y` of the logical space:
    /// told to the client it went down for, where its surface still shows;
    /// where `swipes`, the fingers may be the desktop's swipe.
    pub fn touch_motion(&mut self, time: u32, point: i32, x: f64, y: f64, swipes: bool) {
        if self.touching.taken {
            return;
        }
        if swipes
            && !self.is_locked()
            && !self.is_prompting()
            && is_desktop_swipe(&self.touching.points, point, (x, y))
        {
            self.touching.taken = true;
            self.seat.touch_cancel();
            return;
        }
        if !self
            .touching
            .points
            .iter()
            .any(|held| held.point == point && held.told.is_some())
        {
            return;
        }
        // Read anew at each motion, as Mutter reads it: a surface moved
        // under a point is told it where it is now.
        let Some(origin) = self.seat.touch_surface(point).and_then(|surface| {
            self.origin_of(&surface)
                .filter(|_| takes_pointer(self.is_prompting(), &surface))
        }) else {
            return;
        };
        self.seat.touch_motion(
            time,
            point,
            x - f64::from(origin.x),
            y - f64::from(origin.y),
        );
    }

    /// The point `point` went up at `time`: told where it went down for;
    /// once every finger is up, the desktop's swipe is over.
    pub fn touch_up(&mut self, time: u32, point: i32) {
        let Some(index) = self
            .touching
            .points
            .iter()
            .position(|held| held.point == point)
        else {
            return;
        };
        let down = self.touching.points.remove(index);
        if let Some(pressed) = down.told.filter(|_| !self.touching.taken) {
            let released = self.seat.touch_up(time, point);
            self.touch_released(pressed, released);
        }
        if self.touching.points.is_empty() {
            self.touching.taken = false;
        }
    }

    /// The point that went down with `pressed` went up, told with
    /// `released`, where it was: what a popup's grab may name, as a key's
    /// release may, while that touch is the last press.
    fn touch_released(&mut self, pressed: Serial, released: Option<Serial>) {
        if let Some(press) = self
            .pressed
            .as_mut()
            .filter(|press| press.serial == pressed)
        {
            press.released = released;
        }
    }

    /// The end of a frame of the touch screen's, told to every client told
    /// of a point in it.
    pub fn touch_frame(&self) {
        self.seat.touch_frame();
    }

    /// Every point cancelled: by the device, by the touch screen gone, or
    /// by the session leaving the front or locking. Every client touched is
    /// told so, and the points are forgotten.
    pub fn touch_cancel(&mut self) {
        self.seat.touch_cancel();
        self.touching = Touching::default();
    }
}

#[cfg(test)]
mod tests {
    use super::{Down, SWIPE_THRESHOLD, is_desktop_swipe};

    fn down(point: i32) -> Down {
        Down {
            point,
            at: (100.0, 100.0),
            told: None,
        }
    }

    /// Verifies: M22.155. Technique: boundary values (two and three
    /// fingers; the threshold and past it). Oracle: gnome-shell's
    /// `TouchSwipeGesture` (`GESTURE_FINGER_COUNT` 3) and decision 0116's
    /// threshold of 8 pixels.
    #[test]
    fn three_fingers_that_move_past_the_threshold_are_the_desktop_s_swipe() {
        assert_eq!(SWIPE_THRESHOLD, 8.0);
        let three = [down(0), down(1), down(2)];
        assert!(is_desktop_swipe(&three, 1, (108.5, 100.0)));
        assert!(is_desktop_swipe(&three, 2, (100.0, 91.0)));
        // At the threshold, not past it.
        assert!(!is_desktop_swipe(&three, 1, (108.0, 100.0)));
        // Diagonally: the distance counts, not each axis.
        assert!(is_desktop_swipe(&three, 0, (106.0, 106.0)));
        assert!(!is_desktop_swipe(&three, 0, (105.0, 105.0)));
        // Two fingers, however far: the client's.
        assert!(!is_desktop_swipe(&three[..2], 0, (300.0, 100.0)));
        // A point not down moves nothing.
        assert!(!is_desktop_swipe(&three, 7, (300.0, 100.0)));
    }
}
