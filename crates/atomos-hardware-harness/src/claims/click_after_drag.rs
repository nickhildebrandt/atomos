// SPDX-License-Identifier: Apache-2.0

//! `click-after-drag`: a click after a drag reaches a button -- on the
//! machine's own panel, through a uinput pointer, judged by the kernel's
//! trace (decision 0263, amended 2026-12-24; the coordinator's ruling on
//! pointergrab's review, decision 5).
//!
//! **Why.** On 2026-12-24 the test laptop's person could press windows to
//! focus them, and their buttons took no click, with the mouse or the
//! touchpad: the compositor had refused a popup's grab named by a key's
//! release, and GTK's popover stayed wedged, holding every press of its
//! window (pointergrab). No test and no claim on the laptop saw it. This
//! claim asks it of the machine: the Calculator, started anew, is dragged
//! by its header bar -- pressed, moved, let go -- and then its primary
//! menu's button, where the drag took it, is clicked.
//!
//! **Where.** The Calculator is started anew through the person's service
//! manager ([`super::motion::Manager`]), so that its window is in front,
//! focused, on its first view, and placed as the compositor places a new
//! window: centred in the work area (`desktop/place.rs`, Mutter's
//! `center-new-windows`). Its header bar and its menu's button are where
//! the desktop's QEMU test finds them on its 1280 by 800 screen
//! ([`REFERENCE_SCREEN`], [`HEADER`], [`MENU`]): a centred window keeps
//! its place against the screen's centre, so on another output each is
//! moved by half the difference of the two sizes. The pointer is the
//! placing pointer ([`crate::input::placing_description`]), spanned over
//! the output's mode, so that its value is the output's pixel. A machine
//! with more than one output connected is unmet -- an absolute pointer
//! spans them all.
//!
//! **What holds.** Each run: the drag drew new frames while the window
//! moved, and the click drew a new frame -- the button pressed, the menu
//! shown -- before the way back's Escape. A click that draws nothing did
//! not reach the button: the fault this claim is for. A window that did
//! not follow the drag fails too. Where the window is not where the
//! reference says -- another window's corner in its place cascades it --
//! the click misses, and the claim fails rather than holds: it never holds
//! by a click it did not make.
//!
//! **The entry's blink.** The Calculator's entry has the focus, and its
//! caret blinks as the person set it; the harness changes nothing of
//! theirs. A fade of the caret draws frames a drag or a click did not ask
//! for, so the frames in a fade, as GTK's rhythm tells them
//! ([`crate::blink`]), are neither the drag's nor the click's answer; a run
//! whose only frames after the click lie in fades is not counted, and says
//! so.

use std::time::Duration;

use atomos_frametrace::frames::{self, Output};
use atomos_frametrace::marker::{Input, Marker};
use atomos_frametrace::run;
use atomos_frametrace::trace::{self, Kind as Event, Trace};
use atomos_syscall::uinput::KEY_ESCAPE;
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use super::motion::{Manager, Restarting, SETTLING};
use crate::blink::Fades;
use crate::injection::{self, Blanks, Hardware, Placing, Recording, Typing};
use crate::input::Uinput;
use crate::machine::Machine;
use crate::pace::Wall;

/// The requirements the claim traces to: the primary menu (the rulebook's
/// R23.2), the compositor's input (decision 0116), the harness (0263).
pub const REQUIREMENTS: [&str; 3] = ["R23.2", "0116", "0263"];

/// The app the claim clicks in.
pub const CALCULATOR: &str = "de.ts13.atomos.Calculator";

/// The runs where the run names none.
pub const RUNS: u32 = 3;

/// The screen the reference places are on: the desktop's QEMU test's.
pub const REFERENCE_SCREEN: (u32, u32) = (1280, 800);

/// Where the Calculator, alone and centred on [`REFERENCE_SCREEN`], shows
/// nothing but its header bar: between its back button and its mode's
/// switcher (the desktop's QEMU test, `CALCULATOR_HEADER`).
pub const HEADER: (u32, u32) = (540, 236);

/// Where it has its primary menu's button (`CALCULATOR_MENU`).
pub const MENU: (u32, u32) = (757, 236);

/// How far the drag takes the window: left and down, on the screen
/// (`CALCULATOR_DRAGGED`).
pub const DRAGGED: (i32, i32) = (-120, 80);

/// The pointer's moves a drag is made of.
pub const DRAG_STEPS: i32 = 12;

/// The wait between two of the pointer's moves or presses: a refresh at
/// 60 Hz, so that the compositor reads each as a person's hand gives it.
pub const STEP: Duration = Duration::from_millis(16);

/// The wait after the drag and after the pointer came to the button, so
/// that what they drew has ended before the next is marked.
pub const QUIET: Duration = Duration::from_millis(700);

/// How long the recording goes on after the click: a menu's first frame
/// came 15 to 32 ms after its key on the test laptop (measurement 0248).
pub const ANSWER: Duration = Duration::from_millis(600);

/// How long it goes on after the way back's Escape.
pub const CLOSING: Duration = Duration::from_millis(300);

/// The new frames a drag of the window draws at the least: the window
/// moved more than once.
pub const LEAST_DRAG_FRAMES: usize = 2;

/// The name of the drag's trigger.
const DRAG: &str = "calculator-drag";

/// The name of the click's trigger.
const CLICK: &str = "calculator-click";

/// The size of the one output connected to `machine`, from its connector's
/// first mode (`/sys/class/drm/<card>-<connector>/modes`); none where no
/// output, or more than one, is connected.
#[must_use]
pub fn output(machine: &Machine) -> Option<(u32, u32)> {
    let connected: Vec<String> = machine
        .names("/sys/class/drm")
        .into_iter()
        .filter(|name| name.contains('-'))
        .filter(|name| {
            machine
                .text(&format!("/sys/class/drm/{name}/status"))
                .is_ok_and(|status| status.trim() == "connected")
        })
        .collect();
    let [only] = connected.as_slice() else {
        return None;
    };
    let modes = machine.text(&format!("/sys/class/drm/{only}/modes")).ok()?;
    let (width, height) = modes.lines().next()?.split_once('x')?;
    Some((width.parse().ok()?, height.parse().ok()?))
}

/// `place` on the reference screen, where it is on a screen of `size`: the
/// same against the screen's centre, never off its edges.
#[must_use]
pub fn placed(place: (u32, u32), size: (u32, u32)) -> (u32, u32) {
    let moved = |at: u32, reference: u32, now: u32| {
        let shifted = i64::from(at) + (i64::from(now) - i64::from(reference)) / 2;
        u32::try_from(shifted.clamp(0, i64::from(now.saturating_sub(1)))).unwrap_or(0)
    };
    (
        moved(place.0, REFERENCE_SCREEN.0, size.0),
        moved(place.1, REFERENCE_SCREEN.1, size.1),
    )
}

/// The placing pointer put on `place`, a pixel of the output.
fn place(drive: &mut impl Placing, place: (u32, u32)) -> Result<(), injection::Error> {
    let coordinate = |pixel: u32| i32::try_from(pixel).unwrap_or(i32::MAX);
    drive.place(coordinate(place.0), coordinate(place.1))
}

/// `place` moved by `by`, never below nought.
fn shifted(place: (u32, u32), by: (i32, i32)) -> (u32, u32) {
    (
        place.0.saturating_add_signed(by.0),
        place.1.saturating_add_signed(by.1),
    )
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &crate::command::Settings) -> Conclusion {
    let Some(size) = output(machine) else {
        return record(
            Verdict::Unmet,
            Vec::new(),
            vec![
                "the machine has not one output connected: an absolute pointer spans every output, and the claim asks a machine with one".to_owned(),
            ],
        );
    };
    let mut drive = Hardware::new(machine, Uinput::of(machine), Wall);
    let mut manager = Manager::of(machine);
    clicked(
        size,
        settings.samples.unwrap_or(RUNS),
        &mut drive,
        &mut manager,
    )
}

/// The record of the claim.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Conclusion {
    Conclusion {
        claim: "click-after-drag".to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// `value` as a count a measure holds.
fn counted(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// The claim on an output of `size`, `runs` runs, driven through `drive`,
/// the Calculator started anew by `manager` before each.
pub fn clicked(
    size: (u32, u32),
    runs: u32,
    drive: &mut (impl Typing + Placing + Recording),
    manager: &mut impl Restarting,
) -> Conclusion {
    let attached = drive
        .attach_keyboard()
        .and_then(|keyboard| Ok((keyboard, drive.attach_placing(size.0, size.1)?)));
    let (keyboard, pointer) = match attached {
        Ok(nodes) => nodes,
        Err(error) => {
            drop(drive.detach());
            let verdict = if error.absent() {
                Verdict::Unmet
            } else {
                Verdict::Invalid
            };
            return record(
                verdict,
                Vec::new(),
                vec![format!(
                    "the virtual devices were not attached: {}",
                    atomos_error::said(&error)
                )],
            );
        }
    };
    let mut evidence = vec![format!(
        "the virtual keyboard was read by the compositor as {keyboard}, the placing pointer as {pointer}, on an output of {} by {}; the Calculator started anew before each of {runs} runs, the entry's fades told apart by GTK's rhythm",
        size.0, size.1
    )];
    let mut seen = Vec::new();
    let mut failure = None;
    for index in 1..=runs {
        if let Err(error) = manager.restart(CALCULATOR) {
            failure = Some((
                if error.absent() {
                    Verdict::Unmet
                } else {
                    Verdict::Invalid
                },
                format!(
                    "{CALCULATOR} was not started anew: {}",
                    atomos_error::said(&error)
                ),
            ));
            break;
        }
        drive.pause(SETTLING);
        match ran(size, drive) {
            Ok(text) => seen.push(judged(&text)),
            Err(error) => {
                failure = Some((
                    Verdict::Invalid,
                    format!(
                        "run {index} was not driven and recorded: {}",
                        atomos_error::said(&error)
                    ),
                ));
                break;
            }
        }
    }
    let detached = drive.detach();
    if let Err(error) = &detached {
        evidence.push(format!(
            "what the virtual devices held was not let go: {}",
            atomos_error::said(error)
        ));
    }
    if let Some((verdict, said)) = failure {
        evidence.push(said);
        return record(verdict, Vec::new(), evidence);
    }
    concluded(&seen, detached.is_ok(), evidence)
}

/// One run: the window dragged by its header bar, its menu's button
/// clicked where the drag took it, and the way back's Escape, inside one
/// recording. The recording is read whatever failed; the button and the
/// keys let go by the devices on their way out.
fn ran(
    size: (u32, u32),
    drive: &mut (impl Typing + Placing + Recording),
) -> Result<String, injection::Error> {
    drive.record(Blanks::Every)?;
    let header = placed(HEADER, size);
    let menu = shifted(placed(MENU, size), DRAGGED);
    let driven = dragged(drive, header).and_then(|()| {
        drive.pause(QUIET);
        drive.mark(&Marker::Input(Input::Motion))?;
        place(drive, menu)?;
        drive.pause(QUIET);
        drive.mark(&Marker::Trigger(CLICK.to_owned()))?;
        drive.hold(true)?;
        drive.pause(STEP);
        drive.hold(false)?;
        drive.pause(ANSWER);
        Ok(())
    });
    let marked = drive.mark(&Marker::Input(Input::Key));
    let back = drive
        .press(KEY_ESCAPE, true)
        .and_then(|()| drive.press(KEY_ESCAPE, false));
    drive.pause(CLOSING);
    let trace = drive.recorded();
    let text = driven.and(trace)?;
    marked.and(back).map(|()| text)
}

/// The header bar at `header` pressed, moved by [`DRAGGED`] in
/// [`DRAG_STEPS`] moves, and let go; the drag's trigger marked as it is
/// pressed.
fn dragged(
    drive: &mut (impl Placing + Recording),
    header: (u32, u32),
) -> Result<(), injection::Error> {
    place(drive, header)?;
    drive.pause(QUIET);
    drive.mark(&Marker::Trigger(DRAG.to_owned()))?;
    drive.hold(true)?;
    drive.pause(STEP);
    for step in 1..=DRAG_STEPS {
        let at = shifted(
            header,
            (DRAGGED.0 * step / DRAG_STEPS, DRAGGED.1 * step / DRAG_STEPS),
        );
        place(drive, at)?;
        drive.pause(STEP);
    }
    drive.hold(false)
}

/// What one run's trace shows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// Why the run does not count; none where it does.
    invalid: Vec<String>,
    /// The new frames drawn from the drag's press to the mark after it.
    drag_frames: usize,
    /// From the click's press to its first new frame, where one came
    /// before the way back.
    answer_ns: Option<i64>,
}

/// The time of the first mark `wanted` says is it.
fn marked(trace: &Trace, wanted: impl Fn(&Marker) -> bool) -> Option<i64> {
    trace.events.iter().find_map(|event| match &event.kind {
        Event::Marker(marker) if wanted(marker) => Some(event.time_ns),
        _ => None,
    })
}

/// Each new frame of `output`: when it was submitted, and the blank it was
/// latched at (its delivery's time where the trace says no blank).
fn submitted(output: &Output) -> Vec<(i64, i64)> {
    output
        .new_frames()
        .map(|flip| {
            let blank = output
                .vblank(flip.sequence)
                .map_or(flip.delivered_ns, |vblank| vblank.time_ns);
            (flip.frame_submitted_ns.unwrap_or(flip.delivered_ns), blank)
        })
        .collect()
}

/// One run's trace `text`, seen.
fn judged(text: &str) -> Seen {
    let mut seen = Seen {
        invalid: Vec::new(),
        drag_frames: 0,
        answer_ns: None,
    };
    let trace = match trace::read(text) {
        Ok(trace) => trace,
        Err(error) => {
            seen.invalid.push(atomos_error::said(&error));
            return seen;
        }
    };
    let output = match frames::output(&trace) {
        Ok(output) => output,
        Err(refused) => {
            seen.invalid.push(refused.to_string());
            return seen;
        }
    };
    seen.invalid.extend(
        run::invalidities(&trace, &output)
            .iter()
            .map(ToString::to_string),
    );
    let drag = marked(&trace, |marker| *marker == Marker::Trigger(DRAG.to_owned()));
    let moved = marked(&trace, |marker| *marker == Marker::Input(Input::Motion));
    let click = marked(&trace, |marker| {
        *marker == Marker::Trigger(CLICK.to_owned())
    });
    let back = marked(&trace, |marker| *marker == Marker::Input(Input::Key));
    let (Some(drag), Some(moved), Some(click), Some(back)) = (drag, moved, click, back) else {
        seen.invalid
            .push("the drag, the click or the way back is not marked in the trace".to_owned());
        return seen;
    };
    // The frames before the way back, the entry's fades among them told
    // by GTK's rhythm: neither the drag's nor the click's.
    let frames: Vec<(i64, i64)> = submitted(&output)
        .into_iter()
        .filter(|(at, _)| *at < back)
        .collect();
    let blanks: Vec<i64> = frames.iter().map(|(_, blank)| *blank).collect();
    let fades = Fades::seen(&blanks, output.refresh_ns().unwrap_or(0));
    seen.drag_frames = frames
        .iter()
        .filter(|(at, blank)| (drag..moved).contains(at) && !fades.covers(*blank))
        .count();
    let answers: Vec<&(i64, i64)> = frames.iter().filter(|(at, _)| *at >= click).collect();
    seen.answer_ns = answers
        .iter()
        .find(|(_, blank)| !fades.covers(*blank))
        .map(|(at, _)| at - click);
    if seen.answer_ns.is_none() && !answers.is_empty() {
        seen.invalid.push(
            "every new frame after the click lies in a text cursor's fade, which could stand for its answer"
                .to_owned(),
        );
    }
    seen
}

/// The claim's record from its runs `seen`: failed where a click drew
/// nothing or a drag moved nothing, invalid where too few runs say
/// anything, held otherwise.
fn concluded(seen: &[Seen], detached: bool, mut evidence: Vec<String>) -> Conclusion {
    let valid: Vec<&Seen> = seen.iter().filter(|seen| seen.invalid.is_empty()).collect();
    let unanswered = valid.iter().filter(|seen| seen.answer_ns.is_none()).count();
    let undragged = valid
        .iter()
        .filter(|seen| seen.drag_frames < LEAST_DRAG_FRAMES)
        .count();
    let mut measures = vec![
        Measure::new("unanswered-clicks", counted(unanswered), Unit::Count),
        Measure::new("undragged-runs", counted(undragged), Unit::Count),
        Measure::new("valid-runs", counted(valid.len()), Unit::Count),
        Measure::new("runs", counted(seen.len()), Unit::Count),
    ];
    if let Some(slowest) = valid.iter().filter_map(|seen| seen.answer_ns).max() {
        measures.push(Measure::new("answer-max", slowest, Unit::Nanoseconds));
    }
    for (index, seen) in (1..).zip(seen) {
        evidence.push(format!(
            "run {index}: {} new frames while dragged, {}{}",
            seen.drag_frames,
            seen.answer_ns.map_or_else(
                || "no new frame after the click".to_owned(),
                |answer| format!("the click's first new frame {} us after it", answer / 1_000)
            ),
            if seen.invalid.is_empty() {
                String::new()
            } else {
                format!("; not counted: {}", seen.invalid.join("; "))
            }
        ));
    }
    let verdict = if unanswered > 0 || undragged > 0 {
        Verdict::Failed
    } else if seen.is_empty() || valid.len() * 2 <= seen.len() || !detached {
        Verdict::Invalid
    } else {
        Verdict::Held
    };
    record(verdict, measures, evidence)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_frametrace::scene::Scene;
    use atomos_syscall::uinput::KEY_ESCAPE;
    use atomos_test_record::{Conclusion, Verdict};

    use super::{
        CALCULATOR, DRAG_STEPS, HEADER, MENU, REFERENCE_SCREEN, clicked, output, placed, run,
    };
    use crate::apps;
    use crate::command::Settings;
    use crate::injection::{self, Blanks, Drive, Placing, Recording, Typing};
    use crate::machine::Machine;
    use crate::manager;

    /// The laptop's panel.
    const PANEL: (u32, u32) = (1920, 1080);

    /// A machine the claim drives by script: each recording's trace taken
    /// in turn, the attachments and restarts answered as told, and every
    /// call noted.
    struct Scripted {
        traces: Vec<String>,
        attach: fn() -> Result<String, injection::Error>,
        restart: fn() -> Result<(), apps::Error>,
        refuse_button: bool,
        refuse_detach: bool,
        asked: Vec<String>,
    }

    impl Scripted {
        fn new(traces: Vec<String>) -> Self {
            Self {
                traces,
                attach: || Ok("/dev/input/event18".to_owned()),
                restart: || Ok(()),
                refuse_button: false,
                refuse_detach: false,
                asked: Vec::new(),
            }
        }
    }

    impl Drive for Scripted {
        fn detach(&mut self) -> Result<(), injection::Error> {
            self.asked.push("detach".to_owned());
            if self.refuse_detach {
                return Err(injection::Error::Detached);
            }
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            self.asked.push(format!("pause {}", duration.as_millis()));
        }
    }

    impl Typing for Scripted {
        fn attach_keyboard(&mut self) -> Result<String, injection::Error> {
            self.asked.push("keyboard".to_owned());
            (self.attach)()
        }

        fn press(&mut self, code: u16, pressed: bool) -> Result<(), injection::Error> {
            self.asked.push(format!("key {code} {pressed}"));
            Ok(())
        }
    }

    impl Placing for Scripted {
        fn attach_placing(&mut self, width: u32, height: u32) -> Result<String, injection::Error> {
            self.asked.push(format!("pointer {width}x{height}"));
            Ok("/dev/input/event19".to_owned())
        }

        fn place(&mut self, x: i32, y: i32) -> Result<(), injection::Error> {
            self.asked.push(format!("point {x} {y}"));
            Ok(())
        }

        fn hold(&mut self, pressed: bool) -> Result<(), injection::Error> {
            self.asked.push(format!("button {pressed}"));
            if self.refuse_button {
                return Err(injection::Error::Detached);
            }
            Ok(())
        }
    }

    impl Recording for Scripted {
        fn record(&mut self, blanks: Blanks) -> Result<(), injection::Error> {
            assert_eq!(blanks, Blanks::Every);
            self.asked.push("record".to_owned());
            Ok(())
        }

        fn mark(
            &mut self,
            marker: &atomos_frametrace::marker::Marker,
        ) -> Result<(), injection::Error> {
            self.asked.push(format!("mark {marker:?}"));
            Ok(())
        }

        fn recorded(&mut self) -> Result<String, injection::Error> {
            self.asked.push("recorded".to_owned());
            Ok(self.traces.remove(0))
        }
    }

    impl super::Restarting for Scripted {
        fn restart(&mut self, identifier: &str) -> Result<(), apps::Error> {
            self.asked.push(format!("restart {identifier}"));
            (self.restart)()
        }
    }

    /// A run's trace: the drag marked at blank 2, `dragged` new frames
    /// after it, the mark after the drag at blank 10, the click at blank
    /// 20 and, where `answered`, a frame at blank 22; the way back at
    /// blank 40 and its own frame after it.
    fn trace(dragged: u32, answered: bool) -> String {
        let mut scene = Scene::new();
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..50 {
            scene.blank(index, 50);
        }
        scene.mark(
            Scene::blank_us(2) + 100,
            "frametrace trigger calculator-drag",
        );
        for index in 0..dragged {
            scene
                .frame(Scene::blank_us(3 + index) - 4_000)
                .flip(3 + index, 60);
        }
        scene.mark(Scene::blank_us(10) + 100, "frametrace input motion");
        scene.mark(
            Scene::blank_us(20) + 100,
            "frametrace trigger calculator-click",
        );
        if answered {
            scene.frame(Scene::blank_us(22) - 4_000).flip(22, 60);
        }
        scene.mark(Scene::blank_us(40) + 100, "frametrace input key");
        scene.frame(Scene::blank_us(42) - 4_000).flip(42, 60);
        scene.mark(Scene::blank_us(50), "frametrace stop");
        scene.text()
    }

    /// The claim of `runs` runs driven by `scripted`, its restarts noted
    /// first.
    fn claimed(runs: u32, scripted: &mut Scripted) -> Conclusion {
        let mut manager = Scripted::new(Vec::new());
        manager.restart = scripted.restart;
        let record = clicked(PANEL, runs, scripted, &mut manager);
        scripted.asked.splice(0..0, manager.asked);
        record
    }

    fn measure(record: &Conclusion, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    }

    /// Positive: a drag that moved the window and a click its menu's
    /// button answered hold; the header bar is pressed, moved in steps and
    /// let go, the button clicked where the drag took it, and the way back
    /// pressed inside the recording -- the Calculator started anew before
    /// each run.
    #[test]
    fn a_click_after_a_drag_answered_holds() {
        let mut scripted = Scripted::new(vec![trace(5, true), trace(4, true)]);
        let record = claimed(2, &mut scripted);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "click-after-drag");
        assert_eq!(measure(&record, "unanswered-clicks"), Some(0));
        assert_eq!(measure(&record, "undragged-runs"), Some(0));
        assert_eq!(measure(&record, "valid-runs"), Some(2));
        assert_eq!(measure(&record, "answer-max"), Some(29_234_000));
        let restarts = scripted
            .asked
            .iter()
            .filter(|asked| **asked == format!("restart {CALCULATOR}"))
            .count();
        assert_eq!(restarts, 2);
        let header = placed(HEADER, PANEL);
        assert_eq!(header, (860, 376));
        let from_record: Vec<&str> = scripted
            .asked
            .iter()
            .skip_while(|asked| *asked != "record")
            .map(String::as_str)
            .collect();
        assert_eq!(
            from_record[..5],
            [
                "record",
                "point 860 376",
                "pause 700",
                "mark Trigger(\"calculator-drag\")",
                "button true"
            ]
        );
        // The last move of the drag is the whole drag: left 120, down 80.
        let moves: Vec<&str> = from_record
            .iter()
            .copied()
            .filter(|asked| asked.starts_with("point "))
            .collect();
        let steps = usize::try_from(DRAG_STEPS).expect("few");
        // Each of the two runs: to the header, the drag's steps, the menu.
        assert_eq!(moves.len(), 2 * (1 + steps + 1));
        assert_eq!(moves[steps], "point 740 456");
        // The menu's button, where the drag took it, clicked.
        assert_eq!(moves[steps + 1], "point 957 456");
        let escape = format!("key {KEY_ESCAPE} true");
        let at_escape = from_record
            .iter()
            .position(|asked| *asked == escape)
            .expect("the way back");
        assert_eq!(from_record[at_escape - 1], "mark Input(Key)");
        assert_eq!(scripted.asked.last().map(String::as_str), Some("detach"));
        assert_eq!(
            record.evidence[1],
            "run 1: 5 new frames while dragged, the click's first new frame 29234 us after it"
        );
    }

    /// A click that drew nothing did not reach the button; a window that
    /// drew one frame or none while dragged did not follow the drag:
    /// each fails the claim, and is said by its run.
    #[test]
    fn a_click_that_drew_nothing_or_a_drag_that_moved_nothing_fails() {
        let mut scripted = Scripted::new(vec![trace(5, false)]);
        let record = claimed(1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "unanswered-clicks"), Some(1));
        assert_eq!(measure(&record, "answer-max"), None);
        assert_eq!(
            record.evidence[1],
            "run 1: 5 new frames while dragged, no new frame after the click"
        );
        let mut undragged = Scripted::new(vec![trace(1, true)]);
        let record = claimed(1, &mut undragged);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "undragged-runs"), Some(1));
    }

    /// Runs whose trace says nothing -- unmarked, unstopped, unread -- are
    /// not counted, and a claim of too few counted runs is invalid.
    #[test]
    fn runs_whose_trace_says_nothing_leave_the_claim_invalid() {
        let unmarked: String = trace(5, true)
            .lines()
            .filter(|line| !line.contains("frametrace input motion"))
            .flat_map(|line| [line, "\n"])
            .collect();
        let unstopped: String = trace(5, true)
            .lines()
            .filter(|line| !line.contains("frametrace stop"))
            .flat_map(|line| [line, "\n"])
            .collect();
        let mut scripted = Scripted::new(vec![unmarked, unstopped, "no trace\n".to_owned()]);
        let record = claimed(3, &mut scripted);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(measure(&record, "valid-runs"), Some(0));
        assert!(
            record.evidence[1].ends_with(
                "not counted: the drag, the click or the way back is not marked in the trace"
            ),
            "{record:?}"
        );
        assert!(
            record.evidence[2].contains("the recording's stop is not in the trace"),
            "{record:?}"
        );
        let mut two = Scene::animation(&[true; 3], 4_000, 50);
        two.frame(Scene::blank_us(5) - 4_000).flip_on(1, 5, 60);
        let mut scripted = Scripted::new(vec![two.text()]);
        let record = claimed(1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(record.evidence[1].contains("both flipped"), "{record:?}");
    }

    /// No devices to attach is unmet, devices not made invalid; a
    /// Calculator not on the machine unmet, one that would not start
    /// invalid; a button refused leaves the run invalid, its recording
    /// still read and the way back still pressed; devices that could not
    /// let go leave the claim invalid.
    #[test]
    fn what_the_claim_needs_missing_is_unmet_and_what_failed_invalid() {
        let mut unread = Scripted::new(Vec::new());
        unread.attach = || {
            Err(injection::Error::Unread {
                node: "/dev/input/event18".to_owned(),
                bound: injection::ATTACHING,
            })
        };
        assert_eq!(claimed(1, &mut unread).verdict, Verdict::Unmet);
        assert_eq!(unread.asked, ["keyboard", "detach"]);
        let mut unmade = Scripted::new(Vec::new());
        unmade.attach = || Err(injection::Error::Detached);
        assert_eq!(claimed(1, &mut unmade).verdict, Verdict::Invalid);
        let mut absent = Scripted::new(Vec::new());
        absent.restart = || Err(apps::Error::NoSession);
        let record = claimed(1, &mut absent);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(
            record.evidence[1].starts_with("de.ts13.atomos.Calculator was not started anew"),
            "{record:?}"
        );
        let mut failing = Scripted::new(Vec::new());
        failing.restart = || {
            Err(apps::Error::Manager(manager::Error::Job {
                unit: "app-de.ts13.atomos.Calculator.service".to_owned(),
                result: "failed".to_owned(),
            }))
        };
        assert_eq!(claimed(1, &mut failing).verdict, Verdict::Invalid);
        let mut refused = Scripted::new(vec![trace(5, true)]);
        refused.refuse_button = true;
        let record = claimed(1, &mut refused);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(refused.asked.contains(&"recorded".to_owned()));
        assert!(refused.asked.contains(&format!("key {KEY_ESCAPE} false")));
        let mut kept = Scripted::new(vec![trace(5, true)]);
        kept.refuse_detach = true;
        let record = claimed(1, &mut kept);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(
            record.evidence[1],
            "what the virtual devices held was not let go: no device is attached"
        );
    }

    /// A run whose entry blinks as GTK blinks it -- fades of 18 refreshes
    /// every 36 -- around the click at blank 60, the drag's 5 frames from
    /// blank 3 and, where `answered`, the click's frame at blank 70; the
    /// way back at blank 110.
    fn blinking(answered: bool) -> String {
        let mut scene = Scene::new();
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..125 {
            scene.blank(index, 50);
        }
        scene.mark(
            Scene::blank_us(2) + 100,
            "frametrace trigger calculator-drag",
        );
        scene.mark(Scene::blank_us(10) + 100, "frametrace input motion");
        scene.mark(
            Scene::blank_us(60) + 100,
            "frametrace trigger calculator-click",
        );
        let mut frames: Vec<u32> = (3..8).chain(12..30).chain(48..66).chain(84..102).collect();
        if answered {
            frames.push(70);
        }
        frames.sort_unstable();
        for index in frames {
            scene.frame(Scene::blank_us(index) - 4_000).flip(index, 60);
        }
        scene.mark(Scene::blank_us(110) + 100, "frametrace input key");
        scene.frame(Scene::blank_us(112) - 4_000).flip(112, 60);
        scene.mark(Scene::blank_us(125), "frametrace stop");
        scene.text()
    }

    /// The entry's fades are neither the drag's frames nor the click's
    /// answer: the click is answered by the frame outside them; and a run
    /// whose every frame after the click lies in a fade is not counted,
    /// and says why.
    #[test]
    fn the_entry_s_fades_are_neither_the_drag_s_nor_the_click_s_answer() {
        let mut answered = Scripted::new(vec![blinking(true)]);
        let record = claimed(1, &mut answered);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert!(
            record.evidence[0].ends_with(", the entry's fades told apart by GTK's rhythm"),
            "{record:?}"
        );
        assert_eq!(
            record.evidence[1],
            "run 1: 5 new frames while dragged, the click's first new frame 162570 us after it"
        );
        let mut covered = Scripted::new(vec![blinking(false)]);
        let record = claimed(1, &mut covered);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[1].ends_with(
                "not counted: every new frame after the click lies in a text cursor's fade, which could stand for its answer"
            ),
            "{record:?}"
        );
    }

    /// The one output connected and its first mode; none without one or
    /// with two; and the reference's places moved with the screen's centre,
    /// never off its edges.
    #[test]
    fn the_places_follow_the_one_output_s_centre() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert_eq!(output(&machine), None);
        assert_eq!(run(&machine, &Settings::default()).verdict, Verdict::Unmet);
        let connector = |name: &str, status: &str, modes: &str| {
            let at = machine.path(&format!("/sys/class/drm/{name}"));
            std::fs::create_dir_all(&at).expect("laid out");
            std::fs::write(at.join("status"), format!("{status}\n")).expect("written");
            std::fs::write(at.join("modes"), modes).expect("written");
        };
        std::fs::create_dir_all(machine.path("/sys/class/drm/card1")).expect("laid out");
        connector("card1-eDP-1", "connected", "1920x1080\n1600x900\n");
        connector("card1-HDMI-A-1", "disconnected", "");
        assert_eq!(output(&machine), Some(PANEL));
        // One output, and no device the machine can make: no run is made.
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(
            record.evidence[0].starts_with("the virtual devices were not attached"),
            "{record:?}"
        );
        connector("card1-HDMI-A-1", "connected", "3840x2160\n");
        assert_eq!(output(&machine), None);
        assert_eq!(placed(MENU, REFERENCE_SCREEN), MENU);
        assert_eq!(placed(MENU, PANEL), (1077, 376));
        assert_eq!(placed(HEADER, (640, 400)), (220, 36));
        assert_eq!(placed((0, 0), (640, 400)), (0, 0));
        assert_eq!(placed((1279, 799), (1280, 800)), (1279, 799));
    }
}
