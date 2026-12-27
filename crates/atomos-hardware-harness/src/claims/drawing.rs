// SPDX-License-Identifier: Apache-2.0

//! `drawing`: the screen touched and drawn on through libinput, on the
//! virtual touch screen and the virtual pen (roadmap M22.155; decision
//! 0263): a finger put down left of the screen's centre, moved to the
//! right and lifted, then the pen brought near below it, its tip put down,
//! drawn to the right pressing harder and harder, lifted and taken away.
//!
//! Both devices span [`SPACE`]; the compositor maps a touch screen's and a
//! pen's axes onto its whole logical space, so that on a screen of that
//! size a value is a logical pixel. Each stroke is played as a device's
//! kernel driver frames it, [`FRAMES`] steps a [`FRAME`] apart, with
//! [`SETTLE`] after it. What the session did with them -- which client
//! heard the touch and the pen, through `wl_touch` and tablet-v2 -- is not
//! the claim's to see: it is recorded, and the test that asked it reads
//! the client's side (the QEMU test of a kiosk touched and drawn on).

use std::time::Duration;

use atomos_session_driver::input::{self, PEN_PRESSURE};
use atomos_syscall::uinput::Event;

use crate::command::Settings;
use crate::injection::{Drawing, Hardware, OnScreen};
use crate::machine::Machine;
use crate::pace::Wall;
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "drawing";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["M22.155", "M22.33", "0263"];

/// The space both devices span, in their units: a QEMU machine's screen
/// in logical pixels.
pub const SPACE: (u32, u32) = (1_280, 800);

/// The time between two frames of a stroke: a report rate of 100 Hz.
pub const FRAME: Duration = Duration::from_millis(10);

/// The steps of a stroke.
pub const FRAMES: i32 = 15;

/// How far a stroke moves a step, to the right, in the devices' units.
pub const STEP: i32 = 12;

/// The pause after each stroke, so that the next is no part of it.
pub const SETTLE: Duration = Duration::from_millis(700);

/// A step of a stroke: a frame of its device sent, or a wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A frame of the device's events.
    Frame(OnScreen, Vec<Event>),
    /// A wait.
    Pause(Duration),
}

/// Where the touch's stroke begins: left of the centre.
#[must_use]
pub const fn touch_start() -> (i32, i32) {
    centre(-90, -40)
}

/// Where the pen's stroke begins: left of the centre, below the touch's.
#[must_use]
pub const fn pen_start() -> (i32, i32) {
    centre(-90, 40)
}

/// The centre of [`SPACE`], moved by `dx`, `dy`.
#[expect(
    clippy::cast_possible_wrap,
    reason = "half of a screen's side, far below i32::MAX"
)]
const fn centre(dx: i32, dy: i32) -> (i32, i32) {
    ((SPACE.0 / 2) as i32 + dx, (SPACE.1 / 2) as i32 + dy)
}

/// The two strokes, the touch's and then the pen's.
#[must_use]
pub fn strokes() -> Vec<Step> {
    let (x, y) = touch_start();
    let mut steps = vec![Step::Frame(OnScreen::Touch, input::screen_touched(1, x, y))];
    for step in 1..=FRAMES {
        steps.push(Step::Pause(FRAME));
        steps.push(Step::Frame(
            OnScreen::Touch,
            input::screen_touch_moved(x + step * STEP, y),
        ));
    }
    steps.push(Step::Frame(OnScreen::Touch, input::screen_touch_lifted()));
    steps.push(Step::Pause(SETTLE));
    let (x, y) = pen_start();
    steps.push(Step::Frame(
        OnScreen::Pen,
        input::pen(true, false, (x, y), 0),
    ));
    steps.push(Step::Pause(FRAME));
    for step in 0..=FRAMES {
        let pressure = PEN_PRESSURE * (step + 1) / (FRAMES + 1);
        steps.push(Step::Frame(
            OnScreen::Pen,
            input::pen(true, true, (x + step * STEP, y), pressure),
        ));
        steps.push(Step::Pause(FRAME));
    }
    let end = (x + FRAMES * STEP, y);
    steps.push(Step::Frame(OnScreen::Pen, input::pen(true, false, end, 0)));
    steps.push(Step::Pause(FRAME));
    steps.push(Step::Frame(OnScreen::Pen, input::pen(false, false, end, 0)));
    steps.push(Step::Pause(SETTLE));
    steps
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Conclusion {
    let mut drive = Hardware::new(machine, machine.uinput(), Wall);
    played(&mut drive, &strokes())
}

/// `steps` played through `drive`'s touch screen and pen.
pub fn played(drive: &mut impl Drawing, steps: &[Step]) -> Conclusion {
    let mut evidence = Vec::new();
    let mut frames = 0_i64;
    let verdict = match drive.attach_screen(SPACE.0, SPACE.1) {
        Err(error) => {
            evidence.push(format!(
                "no touch screen and pen were attached: {}",
                atomos_error::said(&error)
            ));
            if error.absent() {
                Verdict::Unmet
            } else {
                Verdict::Failed
            }
        }
        Ok((touch, pen)) => {
            evidence.push(format!(
                "the touch screen is taken by the compositor at {touch}, the pen at {pen}"
            ));
            let mut failed = None;
            for step in steps {
                match step {
                    Step::Frame(device, events) => {
                        if let Err(error) = drive.draw(*device, events) {
                            failed = Some(error);
                            break;
                        }
                        frames += 1;
                    }
                    Step::Pause(duration) => drive.pause(*duration),
                }
            }
            if let Some(error) = failed {
                evidence.push(format!(
                    "a frame was not sent: {}",
                    atomos_error::said(&error)
                ));
                Verdict::Failed
            } else {
                evidence.push("played: a touch's stroke and a pen's".to_owned());
                Verdict::Recorded
            }
        }
    };
    if let Err(error) = drive.detach() {
        evidence.push(format!(
            "the touch screen and the pen were not taken away whole: {}",
            atomos_error::said(&error)
        ));
    }
    Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures: vec![Measure::new("frames-drawn", frames, Unit::Count)],
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_session_driver::input;
    use atomos_syscall::uinput::{ABSOLUTE_PRESSURE, ABSOLUTE_X, Event, Kind};
    use atomos_syscall_process::Errno;

    use super::{FRAMES, SPACE, STEP, pen_start, played, run, strokes, touch_start};
    use crate::command::Settings;
    use crate::injection::{Drawing, Drive, Error, OnScreen};
    use crate::machine::Machine;
    use atomos_test_record::Verdict;

    /// A drive that keeps the frames asked of it, and refuses as it is
    /// told to.
    #[derive(Debug, Default)]
    struct Kept {
        frames: Vec<(OnScreen, Vec<Event>)>,
        pauses: Vec<Duration>,
        unattached: Option<fn() -> Error>,
        refusing_after: Option<usize>,
        undetachable: bool,
    }

    impl Drive for Kept {
        fn detach(&mut self) -> Result<(), Error> {
            if self.undetachable {
                return Err(Error::Injector(input::Error::Sent(Errno::NODEV)));
            }
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            self.pauses.push(duration);
        }
    }

    impl Drawing for Kept {
        fn attach_screen(&mut self, width: u32, height: u32) -> Result<(String, String), Error> {
            assert_eq!((width, height), SPACE);
            self.unattached.map_or_else(
                || {
                    Ok((
                        "/dev/input/event7".to_owned(),
                        "/dev/input/event8".to_owned(),
                    ))
                },
                |error| Err(error()),
            )
        }

        fn draw(&mut self, device: OnScreen, events: &[Event]) -> Result<(), Error> {
            if self.refusing_after == Some(self.frames.len()) {
                return Err(Error::Injector(input::Error::Sent(Errno::NODEV)));
            }
            self.frames.push((device, events.to_vec()));
            Ok(())
        }
    }

    /// The value of `code` in `frame`, where it has one.
    fn value(frame: &[Event], code: u16) -> Option<i32> {
        frame
            .iter()
            .find(|event| event.kind == Kind::Absolute && event.code == code)
            .map(|event| event.value)
    }

    /// Verifies: M22.155. Technique: state-transition of each device.
    /// Oracle: the strokes' frames: the touch's down, moves and lift on
    /// the touch screen alone; the pen near, down pressing harder each
    /// step, up and away on the pen alone; every place on the space.
    #[test]
    fn the_touch_s_stroke_and_the_pen_s_are_played_each_on_its_own_device() {
        let mut drive = Kept::default();
        let record = played(&mut drive, &strokes());
        assert_eq!(record.verdict, Verdict::Recorded);
        let touched: Vec<&Vec<Event>> = drive
            .frames
            .iter()
            .filter(|(device, _)| *device == OnScreen::Touch)
            .map(|(_, frame)| frame)
            .collect();
        let count = usize::try_from(FRAMES).expect("a count");
        assert_eq!(touched.len(), count + 2);
        assert_eq!(
            touched[0],
            &input::screen_touched(1, touch_start().0, touch_start().1)
        );
        assert_eq!(touched[count + 1], &input::screen_touch_lifted());
        let drawn: Vec<&Vec<Event>> = drive
            .frames
            .iter()
            .filter(|(device, _)| *device == OnScreen::Pen)
            .map(|(_, frame)| frame)
            .collect();
        assert_eq!(drawn.len(), count + 4);
        let pressures: Vec<i32> = drawn
            .iter()
            .filter_map(|frame| value(frame, ABSOLUTE_PRESSURE))
            .collect();
        assert_eq!(pressures.first(), Some(&0));
        assert!(
            pressures[1..=count + 1]
                .windows(2)
                .all(|pair| pair[0] < pair[1]),
            "{pressures:?}"
        );
        assert_eq!(value(drawn[1], ABSOLUTE_X), Some(pen_start().0));
        let last_x = pen_start().0 + FRAMES * STEP;
        assert!(last_x < i32::try_from(SPACE.0).expect("a width"));
        assert_eq!(
            drawn[count + 3],
            &input::pen(false, false, (last_x, pen_start().1), 0)
        );
        assert!(drive.pauses.contains(&super::SETTLE));
        assert_eq!(
            record.measures[0].value,
            i64::try_from(drive.frames.len()).expect("small")
        );
    }

    /// Verifies: M22.155. Technique: equivalence partitioning of failures
    /// (no device, a device that is not there, a frame refused, a device
    /// not taken away). Oracle: the record's verdict and its evidence.
    #[test]
    fn a_screen_not_attached_or_a_frame_refused_is_said() {
        let mut drive = Kept {
            unattached: Some(|| Error::Injector(input::Error::Sent(Errno::NODEV))),
            ..Kept::default()
        };
        assert_eq!(played(&mut drive, &strokes()).verdict, Verdict::Failed);
        let mut drive = Kept {
            unattached: Some(|| Error::Unread {
                node: "/dev/input/event7".to_owned(),
                bound: crate::injection::ATTACHING,
            }),
            ..Kept::default()
        };
        let record = played(&mut drive, &strokes());
        assert_eq!((record.verdict, drive.frames.len()), (Verdict::Unmet, 0));
        let mut drive = Kept {
            refusing_after: Some(2),
            undetachable: true,
            ..Kept::default()
        };
        let record = played(&mut drive, &strokes());
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(drive.frames.len(), 2);
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("the touch screen and the pen were not taken away")),
            "{:?}",
            record.evidence
        );
    }

    /// Verifies: M22.155. Technique: error guessing (a machine with no
    /// uinput). Oracle: the record, which says the devices were not
    /// attached.
    #[test]
    fn on_a_machine_with_no_uinput_the_claim_says_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let record = run(&Machine::under(directory.path()), &Settings::default());
        assert_eq!(record.claim, "drawing");
        assert_eq!(record.verdict, Verdict::Unmet, "{:?}", record.evidence);
        assert!(
            record.evidence[0].starts_with("no touch screen and pen were attached"),
            "{:?}",
            record.evidence
        );
    }
}
