// SPDX-License-Identifier: Apache-2.0

//! `gestures`: a touchpad's gestures played through libinput on the
//! virtual touchpad of up to four fingers (roadmap M22.425; decision
//! 0263): two fingers moved together, which libinput reads as scrolling, a
//! pinch of two fingers drawn apart, a hold of two fingers put down and
//! kept still, and a swipe of three and of four fingers.
//!
//! Each is played as a touchpad's kernel driver frames it -- the fingers
//! down, [`FRAMES`] steps a [`FRAME`] apart, the fingers lifted -- with
//! [`SETTLE`] between gestures, longer than libinput's tap timeout, so that
//! no gesture reads as a tap or runs into the next. What the session did
//! with them -- which client heard which, and which the desktop kept -- is
//! not the claim's to see: it is recorded, and the test that asked it reads
//! the client's side (the desktop machine's QEMU test, roadmap M22.425).

use std::time::Duration;

use atomos_session_driver::input::{fingers_down, fingers_moved, fingers_up};
use atomos_syscall::uinput::Event;
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::command::Settings;
use crate::injection::{self, Hardware, Touching};
use crate::machine::Machine;
use crate::pace::Wall;

/// The claim's word.
pub const CLAIM: &str = "gestures";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["M22.425", "M22.33", "0263"];

/// The time between two frames of a gesture: a touchpad's report rate of
/// 100 Hz.
pub const FRAME: Duration = Duration::from_millis(10);

/// The steps of a moving gesture.
pub const FRAMES: i32 = 15;

/// How long the hold's fingers are kept still: past libinput's hold
/// timeout, so that the hold begins before they are lifted.
pub const HOLDING: Duration = Duration::from_millis(600);

/// The pause after each gesture's fingers are lifted: past libinput's tap
/// timeout, so that no gesture reads as a tap or runs into the next.
pub const SETTLE: Duration = Duration::from_millis(700);

/// A step of a gesture: a frame of its fingers sent, or a wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A frame of events.
    Frame(Vec<Event>),
    /// A wait.
    Pause(Duration),
}

/// One gesture played: what it is called, its fingers, and its steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gesture {
    /// Its name, as the record says it.
    pub name: &'static str,
    /// How many fingers it is played with.
    pub fingers: usize,
    /// Its steps.
    pub steps: Vec<Step>,
}

/// The fingers put down at `start` and moved [`FRAMES`] times, each finger
/// by its own `step` a frame, then lifted.
fn moved(name: &'static str, start: &[(i32, i32)], step: &[(i32, i32)]) -> Gesture {
    let mut steps = vec![Step::Frame(fingers_down(1, start)), Step::Pause(FRAME)];
    for frame in 1..=FRAMES {
        let places: Vec<(i32, i32)> = start
            .iter()
            .zip(step)
            .map(|(&(x, y), &(dx, dy))| (x + dx * frame, y + dy * frame))
            .collect();
        steps.push(Step::Frame(fingers_moved(&places)));
        steps.push(Step::Pause(FRAME));
    }
    steps.push(Step::Frame(fingers_up(start.len())));
    steps.push(Step::Pause(SETTLE));
    Gesture {
        name,
        fingers: start.len(),
        steps,
    }
}

/// The gestures the claim plays, in order, on the touchpad's 1200 by 800
/// units (100 by 66 mm): each finger 10 mm from the next, moved 2 mm a
/// frame -- 1.5 mm each way for the pinch.
#[must_use]
pub fn gestures() -> Vec<Gesture> {
    let hold = [(540, 400), (660, 400)];
    vec![
        moved("scroll", &[(540, 300), (660, 300)], &[(0, 24), (0, 24)]),
        moved("pinch", &[(560, 400), (640, 400)], &[(-18, 0), (18, 0)]),
        Gesture {
            name: "hold",
            fingers: hold.len(),
            steps: vec![
                Step::Frame(fingers_down(1, &hold)),
                Step::Pause(HOLDING),
                Step::Frame(fingers_up(hold.len())),
                Step::Pause(SETTLE),
            ],
        },
        moved(
            "swipe",
            &[(480, 400), (600, 400), (720, 400)],
            &[(24, 0); 3],
        ),
        moved(
            "swipe",
            &[(300, 400), (420, 400), (540, 400), (660, 400)],
            &[(24, 0); 4],
        ),
    ]
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Conclusion {
    let mut drive = Hardware::new(machine, machine.uinput(), Wall);
    played(&mut drive, &gestures())
}

/// `gesture`'s steps played through `drive`'s touchpad, each frame sent
/// counted into `frames`.
///
/// # Errors
///
/// The frame refused; its fingers are then lifted as far as the touchpad
/// still takes it, so that none is left down on it.
pub fn gesture_played(
    drive: &mut impl Touching,
    gesture: &Gesture,
    frames: &mut i64,
) -> Result<(), injection::Error> {
    for step in &gesture.steps {
        match step {
            Step::Frame(events) => {
                if let Err(error) = drive.touch(events) {
                    // The refusal is the one said; a lift the touchpad
                    // refuses too leaves the fingers to its detaching.
                    let _lifted = drive.touch(&fingers_up(gesture.fingers));
                    return Err(error);
                }
                *frames += 1;
            }
            Step::Pause(duration) => drive.pause(*duration),
        }
    }
    Ok(())
}

/// `gestures` played through `drive`'s touchpad.
pub fn played(drive: &mut impl Touching, gestures: &[Gesture]) -> Conclusion {
    let mut evidence = Vec::new();
    let mut frames = 0_i64;
    let mut done = 0_i64;
    let verdict = match drive.attach_touchpad() {
        Err(error) => {
            evidence.push(format!(
                "no touchpad was attached: {}",
                atomos_error::said(&error)
            ));
            if error.absent() {
                Verdict::Unmet
            } else {
                Verdict::Failed
            }
        }
        Ok(node) => {
            evidence.push(format!(
                "the touchpad of up to four fingers is taken by the compositor at {node}"
            ));
            let mut failed = None;
            for gesture in gestures {
                if let Err(error) = gesture_played(drive, gesture, &mut frames) {
                    failed = Some(error);
                    break;
                }
                done += 1;
                evidence.push(format!(
                    "played: {} of {} fingers",
                    gesture.name, gesture.fingers
                ));
            }
            match failed {
                Some(error) => {
                    evidence.push(format!(
                        "a frame was not sent: {}",
                        atomos_error::said(&error)
                    ));
                    Verdict::Failed
                }
                None => Verdict::Recorded,
            }
        }
    };
    if let Err(error) = drive.detach() {
        evidence.push(format!(
            "the touchpad was not taken away whole: {}",
            atomos_error::said(&error)
        ));
    }
    Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures: vec![
            Measure::new("gestures-played", done, Unit::Count),
            Measure::new("frames", frames, Unit::Count),
        ],
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_session_driver::input::{self, TOUCHPAD_HEIGHT, TOUCHPAD_WIDTH};
    use atomos_syscall::uinput::{Event, Kind, MULTITOUCH_POSITION_X, MULTITOUCH_SLOT};
    use atomos_syscall_process::Errno;
    use atomos_test_record::Verdict;

    use super::{FRAMES, Gesture, HOLDING, SETTLE, Step, gestures, played, run};
    use crate::command::Settings;
    use crate::injection::{Drive, Error, Touching};
    use crate::machine::Machine;

    /// A drive that keeps the frames and waits asked of it, and refuses
    /// as it is told to.
    #[derive(Debug, Default)]
    struct Kept {
        frames: Vec<Vec<Event>>,
        pauses: Vec<Duration>,
        unattached: Option<fn() -> Error>,
        refusing_after: Option<usize>,
        detached: bool,
        undetachable: bool,
    }

    impl Drive for Kept {
        fn detach(&mut self) -> Result<(), Error> {
            self.detached = true;
            if self.undetachable {
                return Err(Error::Injector(input::Error::Sent(Errno::NODEV)));
            }
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            self.pauses.push(duration);
        }
    }

    impl Touching for Kept {
        fn attach_touchpad(&mut self) -> Result<String, Error> {
            self.unattached
                .map_or_else(|| Ok("/dev/input/event7".to_owned()), |error| Err(error()))
        }

        fn touch(&mut self, events: &[Event]) -> Result<(), Error> {
            if self.refusing_after == Some(self.frames.len()) {
                return Err(Error::Injector(input::Error::Sent(Errno::NODEV)));
            }
            self.frames.push(events.to_vec());
            Ok(())
        }
    }

    /// The slots a frame names, in order.
    fn slots(frame: &[Event]) -> Vec<i32> {
        frame
            .iter()
            .filter(|event| event.kind == Kind::Absolute && event.code == MULTITOUCH_SLOT)
            .map(|event| event.value)
            .collect()
    }

    /// Every gesture's fingers stay on the touchpad from the first frame
    /// to the last, each finger on its own slot, and each gesture ends with
    /// its fingers lifted and the settling wait.
    ///
    /// Verifies: M22.425. Technique: boundary. Oracle: the touchpad's axes
    /// (`TOUCHPAD_WIDTH`, `TOUCHPAD_HEIGHT`).
    #[test]
    fn every_gesture_stays_on_the_touchpad_and_ends_lifted_and_settled() {
        let played = gestures();
        assert_eq!(
            played
                .iter()
                .map(|gesture| (gesture.name, gesture.fingers))
                .collect::<Vec<_>>(),
            [
                ("scroll", 2),
                ("pinch", 2),
                ("hold", 2),
                ("swipe", 3),
                ("swipe", 4)
            ]
        );
        for gesture in &played {
            let frames: Vec<&Vec<Event>> = gesture
                .steps
                .iter()
                .filter_map(|step| match step {
                    Step::Frame(frame) => Some(frame),
                    Step::Pause(_) => None,
                })
                .collect();
            let fingers = i32::try_from(gesture.fingers).expect("a count");
            let every_slot: Vec<i32> = (0..fingers).collect();
            for frame in &frames {
                assert_eq!(slots(frame), every_slot, "{}", gesture.name);
                for event in *frame {
                    if event.kind == Kind::Absolute && event.code == MULTITOUCH_POSITION_X {
                        assert!((0..=TOUCHPAD_WIDTH).contains(&event.value), "{event:?}");
                    }
                    if event.kind == Kind::Absolute && event.code != MULTITOUCH_SLOT {
                        assert!(
                            event.value <= TOUCHPAD_WIDTH.max(TOUCHPAD_HEIGHT),
                            "{event:?}"
                        );
                    }
                }
            }
            assert_eq!(
                frames.last().map(|frame| frame.as_slice()),
                Some(input::fingers_up(gesture.fingers).as_slice()),
                "{}",
                gesture.name
            );
            assert_eq!(gesture.steps.last(), Some(&Step::Pause(SETTLE)));
        }
        // The moving ones step FRAMES times; the hold is kept still.
        let moving = usize::try_from(FRAMES).expect("a count") + 2;
        assert_eq!(
            played
                .iter()
                .map(|gesture| gesture
                    .steps
                    .iter()
                    .filter(|step| matches!(step, Step::Frame(_)))
                    .count())
                .collect::<Vec<_>>(),
            [moving, moving, 2, moving, moving]
        );
        assert!(played[2].steps.contains(&Step::Pause(HOLDING)));
    }

    /// The pinch's two fingers draw apart, the scroll's and the swipes'
    /// move together: what libinput tells a pinch from a scroll or a swipe
    /// by.
    ///
    /// Verifies: M22.425. Technique: partition. Oracle: libinput's
    /// gestures (a pinch's fingers move apart, a swipe's alike).
    #[test]
    fn the_pinch_draws_its_fingers_apart_and_the_others_move_them_together() {
        let positions = |gesture: &Gesture| -> Vec<Vec<i32>> {
            gesture
                .steps
                .iter()
                .filter_map(|step| match step {
                    Step::Frame(frame) => Some(
                        frame
                            .iter()
                            .filter(|event| event.code == MULTITOUCH_POSITION_X)
                            .map(|event| event.value)
                            .collect::<Vec<_>>(),
                    ),
                    Step::Pause(_) => None,
                })
                .filter(|xs: &Vec<i32>| !xs.is_empty())
                .collect()
        };
        let played = gestures();
        let pinch = positions(&played[1]);
        let spread = |xs: &Vec<i32>| xs[1] - xs[0];
        assert!(
            pinch
                .windows(2)
                .all(|pair| spread(&pair[1]) > spread(&pair[0])),
            "{pinch:?}"
        );
        for swipe in &played[3..] {
            let xs = positions(swipe);
            assert!(
                xs.windows(2)
                    .all(|pair| pair[1].iter().zip(&pair[0]).all(|(new, old)| new > old)),
                "{xs:?}"
            );
        }
    }

    /// Played through a drive that takes every frame: every gesture said,
    /// its frames counted, the touchpad taken away, and the record kept for
    /// the client's side to judge.
    ///
    /// Verifies: M22.425. Technique: state-transition. Oracle: the
    /// gestures asked.
    #[test]
    fn played_whole_the_gestures_are_recorded_and_the_touchpad_taken_away() {
        let mut drive = Kept::default();
        let asked = gestures();
        let record = played(&mut drive, &asked);
        assert_eq!(record.verdict, Verdict::Recorded);
        assert!(drive.detached);
        let frames: usize = asked
            .iter()
            .map(|gesture| {
                gesture
                    .steps
                    .iter()
                    .filter(|step| matches!(step, Step::Frame(_)))
                    .count()
            })
            .sum();
        assert_eq!(drive.frames.len(), frames);
        assert_eq!(
            record
                .measures
                .iter()
                .map(|measure| (measure.name.as_str(), measure.value))
                .collect::<Vec<_>>(),
            [
                ("gestures-played", 5),
                ("frames", i64::try_from(frames).expect("a count"))
            ]
        );
        assert_eq!(
            record.evidence,
            [
                "the touchpad of up to four fingers is taken by the compositor at /dev/input/event7",
                "played: scroll of 2 fingers",
                "played: pinch of 2 fingers",
                "played: hold of 2 fingers",
                "played: swipe of 3 fingers",
                "played: swipe of 4 fingers",
            ]
        );
        assert!(drive.pauses.contains(&SETTLE));
    }

    /// No uinput, a compositor that never takes the touchpad, a frame the
    /// kernel refuses: unmet where the machine lacks what the claim needs,
    /// failed where it refused it, and the touchpad taken away each time.
    ///
    /// Verifies: M22.425. Technique: error guessing. Oracle: decision
    /// 0263's verdicts.
    #[test]
    fn a_touchpad_never_attached_is_unmet_and_a_refused_frame_fails() {
        let absent = |error: fn() -> Error| {
            let mut drive = Kept {
                unattached: Some(error),
                ..Kept::default()
            };
            let record = played(&mut drive, &gestures());
            assert!(drive.detached);
            assert_eq!(drive.frames, Vec::<Vec<Event>>::new());
            (record.verdict, record.evidence)
        };
        let (verdict, evidence) = absent(|| Error::Unread {
            node: "/dev/input/event7".to_owned(),
            bound: crate::injection::ATTACHING,
        });
        assert_eq!(verdict, Verdict::Unmet);
        assert!(
            evidence[0].starts_with("no touchpad was attached: no compositor said it took"),
            "{evidence:?}"
        );
        let (verdict, _) = absent(|| Error::NoNode("input9".to_owned()));
        assert_eq!(verdict, Verdict::Failed);
        let mut drive = Kept {
            refusing_after: Some(3),
            ..Kept::default()
        };
        let record = played(&mut drive, &gestures());
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(drive.frames.len(), 3);
        assert!(drive.detached);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "a frame was not sent: the injector failed: an event was not sent: No such device (os error 19)"
            )
        );
    }

    /// A machine with no uinput, the claim run as the program runs it: the
    /// touchpad cannot be made, and the claim is unmet; and a touchpad the
    /// kernel would not take away again is said beside the gestures played.
    ///
    /// Verifies: M22.425. Technique: error guessing. Oracle: decision
    /// 0263's verdicts.
    #[test]
    fn a_machine_without_uinput_is_unmet_and_a_touchpad_kept_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let record = run(&Machine::under(directory.path()), &Settings::default());
        assert_eq!(record.claim, "gestures");
        assert_eq!(record.verdict, Verdict::Unmet, "{:?}", record.evidence);
        let mut drive = Kept {
            undetachable: true,
            ..Kept::default()
        };
        let record = played(&mut drive, &gestures());
        assert_eq!(record.verdict, Verdict::Recorded);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "the touchpad was not taken away whole: the injector failed: an event was not sent: No such device (os error 19)"
            )
        );
    }
}
