// SPDX-License-Identifier: Apache-2.0

//! `clicks`: a clickpad's clicks played through libinput on the virtual
//! touchpad (roadmap M22.739; D-20261229-1128): a press of one finger in
//! the pad's main area, a press at its lower right, a tap of two fingers
//! and of three, a press in the main area beside a thumb resting at the
//! lower left, at the lower middle and at the lower right, and a press of
//! two fingers in the main area.
//!
//! Each is played as a clickpad's kernel driver frames it -- the fingers
//! down, the surface pressed and let up ([`PRESSED`] apart), the fingers
//! lifted; a tap's fingers lifted after [`TAPPED`] -- then left for
//! [`SHOWN`], so that a menu it opens is shown and its popup's grab
//! granted before anything else happens, then followed by Escape, which
//! closes that menu, and by [`SETTLE`], so that no click reads as a tap, a
//! double click or a drag with the next. The button libinput makes of
//! each, by the compositor's software button areas (`atomos-compositor`'s
//! `CLICKPAD`), is the click's own ([`Click::button`]); what the program
//! under the pointer heard is not the claim's to see: it is recorded, and
//! the test that asked it reads the client's side (the desktop machine's
//! QEMU test, roadmap M22.739).

use std::time::Duration;

use atomos_session_driver::input::{finger_added, fingers_down, fingers_up, surface_pressed};
use atomos_syscall::uinput::{BUTTON_LEFT, BUTTON_MIDDLE, BUTTON_RIGHT, Event, KEY_ESCAPE};
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::command::Settings;
use crate::injection::{Hardware, Touching, Typing};
use crate::machine::Machine;
use crate::pace::Wall;

/// The claim's word.
pub const CLAIM: &str = "clicks";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["M22.739", "M22.33", "0263"];

/// How long fingers rest before the surface is pressed, and how long it is
/// held: a press as a hand makes it, and past libinput's tap timeout
/// (180 ms) neither, which a press ends all the same.
pub const PRESSED: Duration = Duration::from_millis(100);

/// libinput's tap timeout (`DEFAULT_TAP_TIMEOUT_PERIOD`,
/// `evdev-mt-touchpad-tap.c`): fingers lifted before it tap.
pub const TAP_TIMEOUT: Duration = Duration::from_millis(180);

/// How long a tap's fingers stay down: under libinput's tap timeout.
pub const TAPPED: Duration = Duration::from_millis(40);

const _: () = assert!(
    TAPPED.as_millis() < TAP_TIMEOUT.as_millis(),
    "a tap's fingers lift before libinput's tap timeout"
);

/// How long after a tap of `fingers` libinput lets its button go: its drag
/// timeout, 160 ms and 20 ms a finger (`DEFAULT_DRAG_TIMEOUT_PERIOD_BASE`,
/// `DEFAULT_DRAG_TIMEOUT_PERIOD_PERFINGER`, `evdev-mt-touchpad-tap.c`).
#[must_use]
pub const fn tap_released(fingers: u64) -> Duration {
    Duration::from_millis(160 + 20 * fingers)
}

/// How long a thumb rests before the finger beside it comes down.
pub const RESTING: Duration = Duration::from_millis(300);

/// How long a click is left before Escape: past libinput's release of a
/// tap's button, which follows the lift by its drag timeout (160 ms and
/// 20 ms a finger, `evdev-mt-touchpad-tap.c`), and a slow machine's frame,
/// so that a menu the click opens is shown -- and its popup's grab granted
/// with the button's serial -- before the key that closes it.
pub const SHOWN: Duration = Duration::from_millis(500);

const _: () = assert!(
    SHOWN.as_millis() > tap_released(3).as_millis(),
    "Escape comes after the button of the tap of the most fingers is let go"
);

/// The pause after each click's Escape: past libinput's tap and drag
/// timeouts and past GTK's double-click time (400 ms), so that no two
/// clicks read as one.
pub const SETTLE: Duration = Duration::from_millis(800);

/// A step of a click: a frame of the touchpad sent, or a wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A frame of events.
    Frame(Vec<Event>),
    /// A wait.
    Pause(Duration),
}

/// How a click is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// The surface pressed down, the touchpad's button.
    Pressed,
    /// The fingers put down and lifted, the surface never pressed.
    Tapped,
}

/// One click played: what it is called, how it is made, its fingers, the
/// button libinput makes of it, and its steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Click {
    /// Its name, as the record says it: one click's alone.
    pub name: &'static str,
    /// How it is made.
    pub made: Made,
    /// How many fingers it is played with.
    pub fingers: usize,
    /// The button libinput makes of it under the software button areas:
    /// `BTN_LEFT`, `BTN_RIGHT` or `BTN_MIDDLE`.
    pub button: u16,
    /// Its steps.
    pub steps: Vec<Step>,
}

/// The pad's main area, where one finger presses: its centre, 50 by 25 mm.
const MAIN: (i32, i32) = (600, 300);

/// The lower right corner, inside libinput's right button area on the
/// harness's 100 by 66.7 mm pad: below 56.7 mm (its lower 15 %, 10 mm)
/// and right of 62.5 mm (five eighths of the width) -- at 91.7 by
/// 63.3 mm.
const CORNER: (i32, i32) = (1_100, 760);

/// Where a thumb rests in the left button area: at 20 by 63.3 mm.
const THUMB_LEFT: (i32, i32) = (240, 760);

/// Where a thumb rests in the middle button area, from three to five
/// eighths of the width: at 50 by 63.3 mm.
const THUMB_MIDDLE: (i32, i32) = (600, 760);

/// Where a thumb rests in the right button area: at 83.3 by 63.3 mm.
const THUMB_RIGHT: (i32, i32) = (1_000, 760);

/// Two fingers side by side in the main area, 10 mm apart.
const TWO: [(i32, i32); 2] = [(540, 300), (660, 300)];

/// Three fingers side by side in the main area, 10 mm apart.
const THREE: [(i32, i32); 3] = [(480, 300), (600, 300), (720, 300)];

/// The surface pressed, held and let up, and the `fingers` lifted: the
/// end of every press.
fn press_ended(fingers: usize) -> [Step; 4] {
    [
        Step::Frame(surface_pressed(true)),
        Step::Pause(PRESSED),
        Step::Frame(surface_pressed(false)),
        Step::Frame(fingers_up(fingers)),
    ]
}

/// `places` put down, rested, the surface pressed and let up, the fingers
/// lifted.
fn pressed(name: &'static str, places: &[(i32, i32)], button: u16) -> Click {
    let mut steps = vec![Step::Frame(fingers_down(1, places)), Step::Pause(PRESSED)];
    steps.extend(press_ended(places.len()));
    Click {
        name,
        made: Made::Pressed,
        fingers: places.len(),
        button,
        steps,
    }
}

/// A thumb put down at `thumb` and rested, a finger put down beside it in
/// the main area, the surface pressed and let up, both lifted.
fn beside_a_thumb(name: &'static str, thumb: (i32, i32), button: u16) -> Click {
    let mut steps = vec![
        Step::Frame(fingers_down(1, &[thumb])),
        Step::Pause(RESTING),
        Step::Frame(finger_added(2, 1, MAIN)),
        Step::Pause(PRESSED),
    ];
    steps.extend(press_ended(2));
    Click {
        name,
        made: Made::Pressed,
        fingers: 2,
        button,
        steps,
    }
}

/// `places` put down and lifted at once, the surface never pressed.
fn tapped(name: &'static str, places: &[(i32, i32)], button: u16) -> Click {
    Click {
        name,
        made: Made::Tapped,
        fingers: places.len(),
        button,
        steps: vec![
            Step::Frame(fingers_down(1, places)),
            Step::Pause(TAPPED),
            Step::Frame(fingers_up(places.len())),
        ],
    }
}

/// The clicks the claim plays, in order, on the touchpad's 1200 by 800
/// units (100 by 66.7 mm), each with the button libinput makes of it.
///
/// Two are pinned as today's behaviour, with libinput's reason. A press of
/// two fingers in the main area is a left click: libinput sets one click
/// method on a pad, and under its software button areas a press with no
/// finger in a button area is "always `BTN_LEFT`"; a tap of two fingers is
/// the right click two fingers make. And a thumb resting in a button area
/// gives that area's button to a press of the finger beside it -- a middle
/// click where it rests at the lower middle, a right click at the lower
/// right: the areas ask no touch whether it is a thumb
/// (`evdev-mt-touchpad-buttons.c`, `tp_post_clickpadbutton_buttons`,
/// libinput 1.28.1 and 1.33.1).
#[must_use]
pub fn clicks() -> Vec<Click> {
    vec![
        pressed("press", &[MAIN], BUTTON_LEFT),
        pressed("press at the lower right", &[CORNER], BUTTON_RIGHT),
        tapped("tap of two fingers", &TWO, BUTTON_RIGHT),
        tapped("tap of three fingers", &THREE, BUTTON_MIDDLE),
        beside_a_thumb(
            "press beside a thumb at the lower left",
            THUMB_LEFT,
            BUTTON_LEFT,
        ),
        beside_a_thumb(
            "press beside a thumb at the lower middle",
            THUMB_MIDDLE,
            BUTTON_MIDDLE,
        ),
        beside_a_thumb(
            "press beside a thumb at the lower right",
            THUMB_RIGHT,
            BUTTON_RIGHT,
        ),
        pressed("press of two fingers", &TWO, BUTTON_LEFT),
    ]
}

/// The name libinput's button `button` is said by.
const fn button_name(button: u16) -> &'static str {
    match button {
        BUTTON_RIGHT => "right",
        BUTTON_MIDDLE => "middle",
        _ => "left",
    }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Conclusion {
    let mut drive = Hardware::new(machine, machine.uinput(), Wall);
    played(&mut drive, &clicks())
}

/// `clicks` played through `drive`'s touchpad, each followed by Escape on
/// its keyboard.
pub fn played(drive: &mut (impl Touching + Typing), clicks: &[Click]) -> Conclusion {
    let mut evidence = Vec::new();
    let mut done = 0_i64;
    let attached = drive
        .attach_keyboard()
        .and_then(|keyboard| Ok((drive.attach_touchpad()?, keyboard)));
    let verdict = match attached {
        Err(error) => {
            evidence.push(format!(
                "the keyboard or the touchpad was not attached: {}",
                atomos_error::said(&error)
            ));
            if error.absent() {
                Verdict::Unmet
            } else {
                Verdict::Failed
            }
        }
        Ok((touchpad, keyboard)) => {
            evidence.push(format!(
                "the touchpad is taken by the compositor at {touchpad}, the keyboard at {keyboard}"
            ));
            let mut failed = None;
            'clicks: for click in clicks {
                for step in &click.steps {
                    let sent = match step {
                        Step::Frame(events) => drive.touch(events),
                        Step::Pause(duration) => {
                            drive.pause(*duration);
                            Ok(())
                        }
                    };
                    if let Err(error) = sent {
                        failed = Some(error);
                        break 'clicks;
                    }
                }
                drive.pause(SHOWN);
                let escaped = drive
                    .press(KEY_ESCAPE, true)
                    .and_then(|()| drive.press(KEY_ESCAPE, false));
                if let Err(error) = escaped {
                    failed = Some(error);
                    break 'clicks;
                }
                drive.pause(SETTLE);
                done += 1;
                evidence.push(format!(
                    "played: {} with {} finger{}, a {} click",
                    click.name,
                    click.fingers,
                    if click.fingers == 1 { "" } else { "s" },
                    button_name(click.button)
                ));
            }
            match failed {
                Some(error) => {
                    evidence.push(format!(
                        "a frame or a key was not sent: {}",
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
            "the touchpad and the keyboard were not taken away whole: {}",
            atomos_error::said(&error)
        ));
    }
    Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures: vec![Measure::new("clicks-played", done, Unit::Count)],
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_session_driver::input::{
        self, TOUCHPAD_HEIGHT, TOUCHPAD_RESOLUTION, TOUCHPAD_WIDTH,
    };
    use atomos_syscall::uinput::{
        BUTTON_LEFT, BUTTON_MIDDLE, BUTTON_RIGHT, Event, KEY_ESCAPE, Kind, MULTITOUCH_POSITION_X,
        MULTITOUCH_POSITION_Y,
    };
    use atomos_syscall_process::Errno;
    use atomos_test_record::Verdict;

    use super::{
        Click, Made, PRESSED, SETTLE, SHOWN, Step, TAP_TIMEOUT, TAPPED, clicks, played, run,
        tap_released,
    };
    use crate::command::Settings;
    use crate::injection::{Drive, Error, Touching, Typing};
    use crate::machine::Machine;

    /// What a drive refuses.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    enum Refusing {
        /// Nothing.
        #[default]
        Nothing,
        /// The keyboard, whose node is not found.
        Keyboard,
        /// The touchpad, never said taken.
        Touchpad,
        /// Every frame after so many.
        FramesAfter(usize),
        /// Every key.
        Keys,
    }

    /// A drive that keeps the frames, keys and waits asked of it, and
    /// refuses as it is told to.
    #[derive(Debug, Default)]
    struct Kept {
        frames: Vec<Vec<Event>>,
        keys: Vec<(u16, bool)>,
        pauses: Vec<Duration>,
        refusing: Refusing,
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
            if self.refusing == Refusing::Touchpad {
                return Err(Error::Unread {
                    node: "/dev/input/event7".to_owned(),
                    bound: crate::injection::ATTACHING,
                });
            }
            Ok("/dev/input/event7".to_owned())
        }

        fn touch(&mut self, events: &[Event]) -> Result<(), Error> {
            if self.refusing == Refusing::FramesAfter(self.frames.len()) {
                return Err(Error::Injector(input::Error::Sent(Errno::NODEV)));
            }
            self.frames.push(events.to_vec());
            Ok(())
        }
    }

    impl Typing for Kept {
        fn attach_keyboard(&mut self) -> Result<String, Error> {
            if self.refusing == Refusing::Keyboard {
                return Err(Error::NoNode("input9".to_owned()));
            }
            Ok("/dev/input/event8".to_owned())
        }

        fn press(&mut self, code: u16, pressed: bool) -> Result<(), Error> {
            if self.refusing == Refusing::Keys {
                return Err(Error::Injector(input::Error::Sent(Errno::NODEV)));
            }
            self.keys.push((code, pressed));
            Ok(())
        }
    }

    /// The frames of `click`.
    fn frames(click: &Click) -> impl Iterator<Item = &Event> {
        click
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Frame(frame) => Some(frame),
                Step::Pause(_) => None,
            })
            .flatten()
    }

    /// The places a click's fingers are put down at, in the touchpad's
    /// units.
    fn places(click: &Click) -> Vec<(i32, i32)> {
        let of = |code| -> Vec<i32> {
            frames(click)
                .filter(|event| event.kind == Kind::Absolute && event.code == code)
                .map(|event| event.value)
                .collect()
        };
        of(MULTITOUCH_POSITION_X)
            .into_iter()
            .zip(of(MULTITOUCH_POSITION_Y))
            .collect()
    }

    /// libinput's software button areas on a pad `width` by `height` units
    /// at the harness's resolution, in its units as libinput computes them
    /// (`tp_init_softbuttons`, libinput 1.28.1, the size `(maximum -
    /// minimum) / resolution` and millimetres made units by
    /// `evdev_device_mm_to_units`, truncated): the button strip's top edge,
    /// the middle button's left edge and the right button's.
    fn areas_of(width: i32, height: i32) -> (f64, f64, f64) {
        let resolution = f64::from(TOUCHPAD_RESOLUTION);
        let width = f64::from(width) / resolution;
        let height = f64::from(height) / resolution;
        // The lower 10 mm, or 15 % of the pad where that is less.
        let top = if height * 0.15 > 10.0 {
            height - 10.0
        } else {
            height * 0.85
        };
        (
            (top * resolution).floor(),
            (width * 0.375 * resolution).floor(),
            (width * 0.625 * resolution).floor(),
        )
    }

    /// The areas of the harness's own pad.
    fn areas() -> (f64, f64, f64) {
        areas_of(TOUCHPAD_WIDTH, TOUCHPAD_HEIGHT)
    }

    /// The button libinput's software button areas make of a press whose
    /// fingers are at `places`: the right button where one is in the right
    /// area, else the middle where one is in the middle area, else the
    /// left -- `tp_post_clickpadbutton_buttons`, middle-button emulation
    /// off, as libinput has it on a clickpad.
    fn by_the_areas(places: &[(i32, i32)]) -> u16 {
        let (top, middle, right) = areas();
        let below = |&(_, y): &(i32, i32)| f64::from(y) >= top;
        let at = |x: i32| f64::from(x);
        if places
            .iter()
            .any(|place| below(place) && at(place.0) > right)
        {
            BUTTON_RIGHT
        } else if places
            .iter()
            .any(|place| below(place) && at(place.0) > middle)
        {
            BUTTON_MIDDLE
        } else {
            BUTTON_LEFT
        }
    }

    /// Verifies: REQ-COMPOSITOR-23, M22.739. Technique: partition. Oracle:
    /// libinput 1.28.1's `tp_init_softbuttons` and
    /// `tp_post_clickpadbutton_buttons`, and its tap map.
    ///
    /// Each press is the button libinput's software button areas make of
    /// it -- one press in each of the main area, the right area, and the
    /// left, middle and right areas under a resting thumb -- and each tap
    /// the button its fingers' count makes (two a right click, three a
    /// middle); every finger on the pad.
    #[test]
    fn each_click_is_the_button_libinput_makes_of_it() {
        let played = clicks();
        assert_eq!(
            played
                .iter()
                .map(|click| (click.name, click.made, click.fingers, click.button))
                .collect::<Vec<_>>(),
            [
                ("press", Made::Pressed, 1, BUTTON_LEFT),
                ("press at the lower right", Made::Pressed, 1, BUTTON_RIGHT),
                ("tap of two fingers", Made::Tapped, 2, BUTTON_RIGHT),
                ("tap of three fingers", Made::Tapped, 3, BUTTON_MIDDLE),
                (
                    "press beside a thumb at the lower left",
                    Made::Pressed,
                    2,
                    BUTTON_LEFT
                ),
                (
                    "press beside a thumb at the lower middle",
                    Made::Pressed,
                    2,
                    BUTTON_MIDDLE
                ),
                (
                    "press beside a thumb at the lower right",
                    Made::Pressed,
                    2,
                    BUTTON_RIGHT
                ),
                ("press of two fingers", Made::Pressed, 2, BUTTON_LEFT),
            ]
        );
        let (top, _, _) = areas();
        for click in &played {
            let places = places(click);
            assert_eq!(places.len(), click.fingers, "{}", click.name);
            for &(x, y) in &places {
                assert!(
                    (0..=TOUCHPAD_WIDTH).contains(&x) && (0..=TOUCHPAD_HEIGHT).contains(&y),
                    "{}: {x}, {y}",
                    click.name
                );
            }
            match click.made {
                Made::Pressed => assert_eq!(by_the_areas(&places), click.button, "{}", click.name),
                // A tap is by its fingers, which are all in the main area.
                Made::Tapped => {
                    assert!(places.iter().all(|&(_, y)| f64::from(y) < top));
                    let by_count = if click.fingers == 2 {
                        BUTTON_RIGHT
                    } else {
                        BUTTON_MIDDLE
                    };
                    assert_eq!(by_count, click.button, "{}", click.name);
                }
            }
        }
        // The harness's pad: its strip from 680 units, its middle button
        // from 450, its right button from 750.
        assert_eq!(areas(), (680.0, 450.0, 750.0));
    }

    /// Verifies: M22.739. Technique: boundary. Oracle: libinput 1.28.1's
    /// `tp_init_softbuttons`.
    ///
    /// The areas' edges as the claim's oracle draws them: a place on the
    /// strip's top edge is in it and one a unit above is not; one on the
    /// right button's left edge is the middle button's and one a unit
    /// right of it the right button's.
    #[test]
    fn the_areas_edges_fall_as_libinput_draws_them() {
        assert_eq!(by_the_areas(&[(751, 680)]), BUTTON_RIGHT);
        assert_eq!(by_the_areas(&[(751, 679)]), BUTTON_LEFT);
        assert_eq!(by_the_areas(&[(750, 680)]), BUTTON_MIDDLE);
        assert_eq!(by_the_areas(&[(451, 680)]), BUTTON_MIDDLE);
        assert_eq!(by_the_areas(&[(450, 680)]), BUTTON_LEFT);
        // The right area wins over the middle, as libinput's order has it.
        assert_eq!(by_the_areas(&[(600, 700), (1000, 700)]), BUTTON_RIGHT);
        // The strip is the lower 15 % of a pad up to 66.7 mm high, as the
        // harness's is, and its lower 10 mm on a higher one: 110 mm down a
        // pad 120 mm high.
        assert_eq!(areas_of(TOUCHPAD_WIDTH, 1_440), (1_320.0, 450.0, 750.0));
    }

    /// Verifies: M22.739. Technique: state-transition. Oracle: the kernel's
    /// clickpad frames (`BTN_LEFT` with the touches) and libinput's tap and
    /// drag timeouts.
    ///
    /// A press rests, presses and lets up before its fingers lift; a tap's
    /// fingers lift before libinput's tap timeout and press nothing.
    #[test]
    fn a_press_presses_the_surface_and_a_tap_lifts_its_fingers_in_time() {
        let presses = |click: &Click| -> Vec<i32> {
            frames(click)
                .filter(|event| event.kind == Kind::Key && event.code == BUTTON_LEFT)
                .map(|event| event.value)
                .collect()
        };
        for click in clicks() {
            let lifted = input::fingers_up(click.fingers);
            assert_eq!(
                click.steps.last(),
                Some(&Step::Frame(lifted)),
                "{}",
                click.name
            );
            match click.made {
                Made::Tapped => {
                    assert_eq!(presses(&click), Vec::<i32>::new());
                    assert!(click.steps.contains(&Step::Pause(TAPPED)));
                }
                Made::Pressed => {
                    assert_eq!(presses(&click), [1, 0], "{}", click.name);
                    assert!(click.steps.contains(&Step::Pause(PRESSED)));
                }
            }
        }
        // libinput lets a tap's button go its drag timeout after the lift,
        // a base shorter than the tap timeout and as much again for each
        // finger.
        assert!(tap_released(0) < TAP_TIMEOUT);
        assert_eq!(
            tap_released(3) + tap_released(1),
            tap_released(2) + tap_released(2)
        );
    }

    /// Verifies: M22.739. Technique: state-transition. Oracle: the clicks
    /// asked.
    ///
    /// Played through a drive that takes everything: each click left to
    /// show its menu, followed by Escape and the settling wait, said with
    /// its button, the devices taken away, and the record kept for the
    /// client's side to judge.
    #[test]
    fn played_whole_each_click_is_said_and_followed_by_escape() {
        let mut drive = Kept::default();
        let asked = clicks();
        let record = played(&mut drive, &asked);
        assert_eq!(record.verdict, Verdict::Recorded);
        assert!(drive.detached);
        assert_eq!(
            drive.keys,
            [(KEY_ESCAPE, true), (KEY_ESCAPE, false)].repeat(8)
        );
        let count = |wait: Duration| drive.pauses.iter().filter(|&&pause| pause == wait).count();
        assert_eq!((count(SHOWN), count(SETTLE)), (8, 8));
        assert_eq!(
            record
                .measures
                .iter()
                .map(|measure| (measure.name.as_str(), measure.value))
                .collect::<Vec<_>>(),
            [("clicks-played", 8)]
        );
        assert_eq!(
            record.evidence,
            [
                "the touchpad is taken by the compositor at /dev/input/event7, the keyboard at /dev/input/event8",
                "played: press with 1 finger, a left click",
                "played: press at the lower right with 1 finger, a right click",
                "played: tap of two fingers with 2 fingers, a right click",
                "played: tap of three fingers with 3 fingers, a middle click",
                "played: press beside a thumb at the lower left with 2 fingers, a left click",
                "played: press beside a thumb at the lower middle with 2 fingers, a middle click",
                "played: press beside a thumb at the lower right with 2 fingers, a right click",
                "played: press of two fingers with 2 fingers, a left click",
            ]
        );
    }

    /// Verifies: M22.739. Technique: fault-injection. Oracle: decision
    /// 0263's verdicts.
    ///
    /// A compositor that never takes the touchpad, a keyboard whose node is
    /// not found, a frame or a key the kernel refuses, a machine with no
    /// uinput, a device not taken away: unmet where the machine lacks what
    /// the claim needs, failed where it refused it, the devices taken away
    /// each time.
    #[test]
    fn a_touchpad_never_attached_is_unmet_and_a_refused_frame_or_key_fails() {
        let refused = |refusing| {
            let mut drive = Kept {
                refusing,
                ..Kept::default()
            };
            let record = played(&mut drive, &clicks());
            assert!(drive.detached);
            (record, drive.frames.len())
        };
        let (record, frames) = refused(Refusing::Touchpad);
        assert_eq!((record.verdict, frames), (Verdict::Unmet, 0));
        assert!(
            record.evidence[0].starts_with(
                "the keyboard or the touchpad was not attached: no compositor said it took"
            ),
            "{:?}",
            record.evidence
        );
        let (record, frames) = refused(Refusing::Keyboard);
        assert_eq!((record.verdict, frames), (Verdict::Failed, 0));
        let (record, frames) = refused(Refusing::FramesAfter(2));
        assert_eq!((record.verdict, frames), (Verdict::Failed, 2));
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "a frame or a key was not sent: the injector failed: an event was not sent: No such device (os error 19)"
            )
        );
        let (record, _) = refused(Refusing::Keys);
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(record.measures[0].value, 0);
        let (record, _) = refused(Refusing::Nothing);
        assert_eq!(record.verdict, Verdict::Recorded);
        let directory = tempfile::tempdir().expect("a directory");
        let record = run(&Machine::under(directory.path()), &Settings::default());
        assert_eq!(record.claim, "clicks");
        assert_eq!(record.verdict, Verdict::Unmet, "{:?}", record.evidence);
        let mut drive = Kept {
            undetachable: true,
            ..Kept::default()
        };
        let record = played(&mut drive, &clicks());
        assert_eq!(record.verdict, Verdict::Recorded);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "the touchpad and the keyboard were not taken away whole: the injector failed: an event was not sent: No such device (os error 19)"
            )
        );
    }
}
