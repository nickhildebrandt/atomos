// SPDX-License-Identifier: Apache-2.0

//! `scrolling`: what the desktop spends while a person scrolls a folder of
//! [`super::workload::SCROLLED_FILES`] files in Files with a touchpad's
//! two fingers (roadmap M22.750, M22.33's battery case; study energywhole,
//! 2026-12-29), measured as [`super::workload`] says.
//!
//! The common way a laptop is scrolled, and the one that keeps the
//! compositor and the toolkit drawing at the display's rate: the fingers
//! moved and lifted while they move, so that the view goes on by itself
//! and slows -- the kinetic tail -- after they left the touchpad. Each
//! scroll is played on the harness's virtual touchpad as `gestures` plays
//! its two fingers ([`super::gestures`]): two fingers 10 mm apart put
//! down, moved together [`STEP`] units (1 mm) a frame at the touchpad's
//! 100 Hz for [`MOTION_FRAMES`] frames -- 40 mm in 400 ms, a flick of
//! 100 mm a second --, and lifted; one scroll every [`PERIOD`].
//!
//! **Which way.** Five scrolls ([`TURN`]) towards the folder's end, five
//! more, then five back and five on, turn about: the view swings between
//! five and ten scrolls' way into the folder and never reaches its first
//! or last row, where a scroll would draw nothing. The fingers move up
//! the touchpad to go on: the compositor sets natural scrolling on every
//! touchpad, as GNOME's default is (`atomos-compositor`'s
//! `input::libinput::settings`), so the content follows the fingers.
//!
//! **Scrolled only in the person's session in front and unlocked**: where
//! it stands is asked of logind before each turn's first scroll, and the
//! scrolling stops, the run invalid, where it is locked or behind. A
//! scroll whose frame the touchpad refused lifts its fingers before the
//! scrolling stops ([`super::gestures::gesture_played`]).

use std::time::Duration;

use atomos_session_driver::input::{fingers_down, fingers_moved, fingers_up};

use super::gestures::{self, FRAME, Gesture, Step};
use super::resize::{Fault, Front, in_front};
use super::workload::Played;
use crate::command::Settings;
use crate::injection::Touching;
use crate::machine::Machine;
use atomos_test_record::Conclusion;

/// The claim's word.
pub const CLAIM: &str = "scrolling";

/// The time from one scroll's fingers down to the next's.
pub const PERIOD: Duration = Duration::from_secs(3);

/// The frames the fingers move in: 400 ms at the touchpad's 100 Hz.
pub const MOTION_FRAMES: i32 = 40;

/// How far the fingers move a frame, in the touchpad's units: 1 mm.
pub const STEP: i32 = 12;

/// The scrolls one way before the view turns.
pub const TURN: u32 = 5;

/// Where the two fingers are across the touchpad: 10 mm apart about its
/// middle.
pub const ACROSS: [i32; 2] = [540, 660];

/// Where the fingers are lowest on the touchpad, in its units; they move
/// [`MOTION_FRAMES`] times [`STEP`] up from there, or down to it.
pub const LOWEST: i32 = 680;

/// Whether scroll `index`, from nought, goes towards the folder's end: the
/// first two turns, and every other turn after them.
#[must_use]
pub const fn onwards(index: u32) -> bool {
    let turn = index / TURN;
    turn < 2 || turn % 2 == 1
}

/// One scroll: the fingers down, moved up the touchpad -- onwards -- or
/// down it, lifted while they move, and the wait to the next.
#[must_use]
pub fn scroll(onwards: bool) -> Gesture {
    let (from, step) = if onwards {
        (LOWEST, -STEP)
    } else {
        (LOWEST - STEP * MOTION_FRAMES, STEP)
    };
    let at = |frame: i32| ACROSS.map(|x| (x, from + step * frame));
    let mut steps = vec![Step::Frame(fingers_down(1, &at(0))), Step::Pause(FRAME)];
    for frame in 1..=MOTION_FRAMES {
        steps.push(Step::Frame(fingers_moved(&at(frame))));
        steps.push(Step::Pause(FRAME));
    }
    steps.push(Step::Frame(fingers_up(ACROSS.len())));
    let played = FRAME * u32::try_from(MOTION_FRAMES + 1).unwrap_or(u32::MAX);
    steps.push(Step::Pause(PERIOD.saturating_sub(played)));
    Gesture {
        name: if onwards { "onwards" } else { "back" },
        fingers: ACROSS.len(),
        steps,
    }
}

/// The scrolls `seconds` hold: one each [`PERIOD`], as many as fit.
#[must_use]
pub fn scrolls(seconds: u32) -> u32 {
    u32::try_from(u64::from(seconds) / PERIOD.as_secs()).unwrap_or(u32::MAX)
}

/// `scrolls` scrolls played through `drive`'s touchpad, scroll `index`
/// the [`scroll`] [`onwards`] says, where the session stands asked of
/// `front` before each turn's first: how many were played whole, and why
/// the scrolling stopped short where it did.
pub fn played(
    drive: &mut impl Touching,
    scrolls: u32,
    front: &mut impl FnMut() -> Front,
) -> Played {
    let mut done = 0;
    let mut frames = 0;
    for index in 0..scrolls {
        let turns = index.is_multiple_of(TURN);
        let step = if turns { in_front(front) } else { Ok(()) }.and_then(|()| {
            gestures::gesture_played(drive, &scroll(onwards(index)), &mut frames)
                .map_err(Fault::Driven)
        });
        if let Err(fault) = step {
            return Played {
                done,
                short: Some(fault),
            };
        }
        done += 1;
    }
    Played { done, short: None }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Conclusion {
    super::workload::run(super::workload::Workload::Scrolling, machine, settings)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_session_driver::input::{TOUCHPAD_HEIGHT, fingers_up};
    use atomos_syscall::uinput::{Event, Kind, MULTITOUCH_POSITION_Y};

    use super::{LOWEST, MOTION_FRAMES, PERIOD, STEP, TURN, onwards, played, scroll, scrolls};
    use crate::claims::gestures::{FRAME, Step};
    use crate::claims::resize::{Fault, Front};
    use crate::injection::{Drive, Error, Touching};

    /// Verifies: M22.750's scrolling, the view kept inside the folder.
    /// Technique: the course of the turns. Oracle: specification -- two
    /// turns on, then back and on in turn, so that the view's place in
    /// scrolls stays from five to ten.
    #[test]
    fn the_view_swings_between_five_and_ten_scrolls_into_the_folder() {
        let mut place = 0_i32;
        let mut places = Vec::new();
        for index in 0..100 {
            place += if onwards(index) { 1 } else { -1 };
            places.push(place);
        }
        assert_eq!(places[..10], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert!(
            places[10..].iter().all(|place| (5..=10).contains(place)),
            "{places:?}"
        );
    }

    /// The fingers' heights in `events`.
    fn heights(events: &[Event]) -> Vec<i32> {
        events
            .iter()
            .filter(|event| event.kind == Kind::Absolute && event.code == MULTITOUCH_POSITION_Y)
            .map(|event| event.value)
            .collect()
    }

    /// Verifies: M22.750's scrolling, each scroll a flick with its kinetic
    /// tail. Technique: boundary -- the fingers' path inside the touchpad,
    /// their lift while they move, the scroll's time. Oracle: the brief's
    /// framing (fingers down, 100 Hz for 400 ms, lift) and the touchpad's
    /// axes.
    #[test]
    fn each_scroll_moves_two_fingers_at_100_hz_for_400_ms_and_lifts_them_moving() {
        for onwards in [true, false] {
            let gesture = scroll(onwards);
            let frames: Vec<&Vec<Event>> = gesture
                .steps
                .iter()
                .filter_map(|step| match step {
                    Step::Frame(frame) => Some(frame),
                    Step::Pause(_) => None,
                })
                .collect();
            assert_eq!(
                frames.len(),
                usize::try_from(MOTION_FRAMES).expect("few") + 2
            );
            assert_eq!(*frames[frames.len() - 1], fingers_up(2));
            let path: Vec<i32> = frames[..frames.len() - 1]
                .iter()
                .map(|frame| heights(frame)[0])
                .collect();
            let step = if onwards { -STEP } else { STEP };
            assert!(
                path.windows(2).all(|pair| pair[1] - pair[0] == step),
                "{path:?}"
            );
            assert!(path.iter().all(|y| (0..=TOUCHPAD_HEIGHT).contains(y)));
            assert!(path.contains(&LOWEST));
            assert!(
                frames[1..frames.len() - 1]
                    .iter()
                    .all(|frame| heights(frame).len() == 2)
            );
            let time: Duration = gesture
                .steps
                .iter()
                .filter_map(|step| match step {
                    Step::Pause(duration) => Some(*duration),
                    Step::Frame(_) => None,
                })
                .sum();
            assert_eq!(time, PERIOD);
            // The lift is the frame after the last move, the fingers still
            // moving: no rest before it, which would stop the view.
            let last = gesture.steps.len() - 2;
            assert!(matches!(gesture.steps[last], Step::Frame(_)));
            assert_eq!(gesture.steps[last - 1], Step::Pause(FRAME));
        }
        assert_eq!(scrolls(300), 100);
        assert_eq!(scrolls(2), 0);
        assert_eq!(scrolls(u32::MAX), u32::MAX / 3);
        assert_eq!(scroll(onwards(10)).name, "back");
    }

    /// A touchpad that keeps the frames it was sent, and refuses the one
    /// it is told to, once.
    #[derive(Debug, Default)]
    struct Pad {
        frames: Vec<Vec<Event>>,
        paused: Duration,
        refusing_at: Option<usize>,
    }

    impl Drive for Pad {
        fn detach(&mut self) -> Result<(), Error> {
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            self.paused += duration;
        }
    }

    impl Touching for Pad {
        fn attach_touchpad(&mut self) -> Result<String, Error> {
            Ok("/dev/input/event7".to_owned())
        }

        fn touch(&mut self, events: &[Event]) -> Result<(), Error> {
            if self.refusing_at == Some(self.frames.len()) {
                self.refusing_at = None;
                return Err(Error::Detached);
            }
            self.frames.push(events.to_vec());
            Ok(())
        }
    }

    /// Verifies: M22.750's scrolling, played whole into a session in
    /// front only, no finger left down. Technique: state transition --
    /// played whole, a frame refused mid-scroll, the session locked at the
    /// second turn. Oracle: specification.
    #[test]
    fn scrolls_are_played_whole_and_a_refused_frame_or_a_locked_session_stops_them() {
        let mut pad = Pad::default();
        let mut asked = 0;
        let whole = played(&mut pad, scrolls(30), &mut || {
            asked += 1;
            Front::Open
        });
        assert_eq!(whole.done, 10);
        assert!(whole.short.is_none());
        assert_eq!(pad.paused, PERIOD * 10);
        // Before each turn's first scroll: 0 and 5.
        assert_eq!(asked, 2);
        let mut pad = Pad {
            refusing_at: Some(50),
            ..Pad::default()
        };
        let refused = played(&mut pad, scrolls(30), &mut || Front::Open);
        assert_eq!(refused.done, 1);
        assert!(matches!(
            refused.short,
            Some(Fault::Driven(Error::Detached))
        ));
        // The second scroll's fingers, down at frame 42, lifted after the
        // refusal.
        assert_eq!(pad.frames.len(), 51);
        assert_eq!(pad.frames[50], fingers_up(2));
        let mut asked = 0;
        let locked = played(&mut Pad::default(), scrolls(30), &mut || {
            asked += 1;
            if asked == 1 {
                Front::Open
            } else {
                Front::Locked
            }
        });
        assert_eq!(locked.done, i64::from(TURN));
        assert!(matches!(locked.short, Some(Fault::Session(Front::Locked))));
    }
}
