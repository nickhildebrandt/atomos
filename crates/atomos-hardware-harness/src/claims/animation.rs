// SPDX-License-Identifier: Apache-2.0

//! `overview` and `window-switcher`: the shell's two keyboard animations
//! run at the display rate on the laptop's own panel -- no dropped frame
//! at 60 Hz, the first frame within two refreshes of the key at the 95th
//! percentile (rules R22.53, desktop-quality FL-3, FL-20 to FL-22) --
//! while each of the overview's frames redraws the whole output (porting
//! record D-36: its backdrop's colour changes all of it), measured by the
//! fluidity harness's judge (decision 0225) on the real display rather
//! than on vkms. The coordinator's shellpolish decision of 2026-12-22
//! (item 3) made this measurement a claim of the laptop's (M22.33): it
//! must hold before M22's "Feature done".
//!
//! A run, `samples` of them ([`RUNS`] by default):
//!
//! 1. the kernel's frame recorder started -- first, so that its start,
//!    which allocates its buffers, lengthens no wait the keys count on;
//! 2. the keys that lead up to the animation, and a wait for what they
//!    show to settle;
//! 3. the trigger marked (`frametrace trigger <claim>`), and the key that
//!    starts the animation pressed or let go at once after it; frames
//!    submitted before the trigger are not the animation's;
//! 4. the animation's duration and [`TAIL`], so that the recording holds
//!    a blank after its end, and the recording stopped;
//! 5. the keys that close what was opened, the desktop left as it was
//!    found, and [`REST`].
//!
//! **The overview**: Super let go opens it -- the compositor toggles the
//! overview on Super's release, not its press, so the trigger is marked
//! between the two -- and the windows move to their slots in 250 ms
//! (`ANIMATION_TIME`, `EASE_OUT_QUAD`); Super pressed and let go again
//! leaves it.
//!
//! **The window switcher**: the animation measured is its popup's fade-out
//! on Alt's release, 100 ms (`POPUP_FADE_OUT_TIME`). Alt held and Tab
//! start the switch; its popup shows 150 ms later (`POPUP_DELAY_TIMEOUT`),
//! and nothing moves while it shows: it is shown whole, without a fade-in,
//! as gnome-shell's is. The switch's one animation is therefore the fade,
//! and its trigger is the key that ends the switch. The popup is waited
//! for [`SHOWING`] -- after its delay, before the 500 ms at which an
//! application of several windows shows them (`THUMBNAIL_POPUP_TIME`).
//! The release chooses the application used before; a quick Alt+Tab
//! after the recording, let go before any popup shows, chooses back the
//! one that was in front. The durations are the compositor's own
//! (`desktop/overview.rs`, `desktop/switcher.rs`); the list is the shell's
//! switcher component's, whose surface the compositor fades (the
//! coordinator's switcher decision of 2026-12-22), which a desktop image
//! starts as a unit of the person's session (D-20261222-2030); where it is
//! not running, no list shows and nothing fades, which shows as frames
//! that stop before the animation's end.
//!
//! Where a run fails half-way, it is finished rather than escaped: the
//! keys it held are let go -- which opens the overview, or ends a switch
//! Tab started -- and, where that opened something, the keys that close a
//! whole run close it too. No Escape is pressed: with nothing open it
//! reaches the focused window, and Alt+Escape without a switch cycles the
//! windows. The recording is stopped and taken away on every path.
//!
//! Each run is judged by `atomos_frametrace::run`, the runs together by
//! `atomos_frametrace::batch`, dropped frames gated: the claim holds where
//! the batch passed, is invalid where too few runs were valid to say
//! anything (the fluidity harness's infrastructure failure, its exit 75),
//! and failed otherwise.

use std::time::Duration;

use atomos_frametrace::batch::{self, Judgement, Policy};
use atomos_frametrace::marker::Marker;
use atomos_frametrace::run::{self, Run};
use atomos_frametrace::trace;
use atomos_syscall::uinput::{KEY_LEFT_ALT, KEY_LEFT_META, KEY_TAB};
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::command::Settings;
use crate::injection::{self, Hardware, Recording, Typing};
use crate::input::Uinput;
use crate::machine::Machine;
use crate::pace::Wall;

/// The requirements the claims trace to.
pub const REQUIREMENTS: [&str; 9] = [
    "R22.53", "FL-3", "FL-20", "FL-21", "FL-22", "D-36", "M22.33", "0225", "0263",
];

/// The runs of an animation where the run names none: half the desktop
/// suites' batch of twenty (FL-3), a minute of the laptop's.
pub const RUNS: u32 = 10;

/// How long the overview takes to open (`ANIMATION_TIME`).
pub const OVERVIEW: Duration = Duration::from_millis(250);

/// How long the switcher's popup takes to fade out (`POPUP_FADE_OUT_TIME`).
pub const FADE: Duration = Duration::from_millis(100);

/// How long Alt is held after Tab before it is let go: the popup shows
/// after 150 ms and has settled, and no application's windows show yet.
pub const SHOWING: Duration = Duration::from_millis(400);

/// How long the recording goes on after the animation's end: six
/// refreshes at 60 Hz, so that it holds a blank after the end.
pub const TAIL: Duration = Duration::from_millis(100);

/// The wait after a run's keys closed what it opened: the overview's
/// passage back, or the popup's fade, and the desktop at rest again.
pub const REST: Duration = Duration::from_secs(1);

/// A key pressed, or let go.
type Stroke = (u16, bool);

/// A shell animation a key starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Animation {
    /// The activities overview opened by Super.
    Overview,
    /// The window switcher's popup faded out by Alt's release.
    WindowSwitcher,
}

impl Animation {
    /// The claim's word, which is also its trigger's name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::WindowSwitcher => "window-switcher",
        }
    }

    /// How long the animation takes from its key.
    #[must_use]
    pub const fn duration(self) -> Duration {
        match self {
            Self::Overview => OVERVIEW,
            Self::WindowSwitcher => FADE,
        }
    }

    /// The keys that lead up to the trigger.
    const fn opening(self) -> &'static [Stroke] {
        match self {
            Self::Overview => &[(KEY_LEFT_META, true)],
            Self::WindowSwitcher => &[(KEY_LEFT_ALT, true), (KEY_TAB, true), (KEY_TAB, false)],
        }
    }

    /// The wait after them, for what they show to settle.
    const fn settling(self) -> Duration {
        match self {
            Self::Overview => Duration::ZERO,
            Self::WindowSwitcher => SHOWING,
        }
    }

    /// The key that starts the animation, at once after its trigger.
    const fn starting(self) -> &'static [Stroke] {
        match self {
            Self::Overview => &[(KEY_LEFT_META, false)],
            Self::WindowSwitcher => &[(KEY_LEFT_ALT, false)],
        }
    }

    /// The keys that close what a run opened: the overview left, the window
    /// that was in front chosen back.
    const fn closing(self) -> &'static [Stroke] {
        match self {
            Self::Overview => &[(KEY_LEFT_META, true), (KEY_LEFT_META, false)],
            Self::WindowSwitcher => &[
                (KEY_LEFT_ALT, true),
                (KEY_TAB, true),
                (KEY_TAB, false),
                (KEY_LEFT_ALT, false),
            ],
        }
    }

    /// The keys that let go what a run left held after `opened` of its
    /// opening keys were pressed and its starting key was not.
    const fn finishing(self, opened: usize) -> &'static [Stroke] {
        match (self, opened) {
            (_, 0) => &[],
            (Self::Overview, _) | (Self::WindowSwitcher, 1 | 3..) => self.starting(),
            (Self::WindowSwitcher, 2) => &[(KEY_TAB, false), (KEY_LEFT_ALT, false)],
        }
    }

    /// Whether the keys that let go what `opened` opening keys held open
    /// something the closing keys must close: the overview, once Super was
    /// pressed; a switch, once Tab was.
    const fn toggled(self, opened: usize) -> bool {
        match self {
            Self::Overview => opened >= 1,
            Self::WindowSwitcher => opened >= 2,
        }
    }

    /// What starts it and how long it is given, said.
    const fn source(self) -> &'static str {
        match self {
            Self::Overview => {
                "Super let go opens the overview, whose windows move to their slots in 250 ms (ANIMATION_TIME, EASE_OUT_QUAD)"
            }
            Self::WindowSwitcher => {
                "Alt let go ends the switch, whose popup fades out in 100 ms (POPUP_FADE_OUT_TIME); it showed 150 ms after Tab without a fade-in, so the fade is the switch's animation"
            }
        }
    }
}

/// Why the runs were not driven to their end.
#[derive(Debug, thiserror::Error)]
enum Undriven {
    /// A run was not driven or its recording not read.
    #[error("run {index} was not driven and recorded")]
    Run {
        /// The run's number, from 1.
        index: u32,
        /// Why.
        #[source]
        source: injection::Error,
    },
    /// The virtual keyboard stayed.
    #[error("the virtual keyboard was not taken away")]
    Kept(#[source] injection::Error),
}

/// The claim asked of the machine.
#[must_use]
pub fn run(animation: Animation, machine: &Machine, settings: &Settings) -> Conclusion {
    let mut drive = Hardware::new(machine, Uinput::of(machine), Wall);
    measured(animation, settings.samples.unwrap_or(RUNS), &mut drive)
}

/// A record of the claim for `animation` with `verdict`, `measures` and
/// `evidence`.
fn record(
    animation: Animation,
    verdict: Verdict,
    measures: Vec<Measure>,
    evidence: Vec<String>,
) -> Conclusion {
    Conclusion {
        claim: animation.word().to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// `duration` in nanoseconds.
fn nanoseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

/// The claim for `animation` measured through `drive`: `runs` runs.
pub fn measured(
    animation: Animation,
    runs: u32,
    drive: &mut (impl Typing + Recording),
) -> Conclusion {
    let failed = |verdict, why: String| record(animation, verdict, Vec::new(), vec![why]);
    let node = match drive.attach_keyboard() {
        Ok(node) => node,
        Err(error) => {
            let verdict = if error.absent() {
                Verdict::Unmet
            } else {
                Verdict::Invalid
            };
            return failed(
                verdict,
                format!(
                    "the virtual keyboard was not attached: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let driven = driven(animation, runs, drive);
    let detached = drive.detach().map_err(Undriven::Kept);
    match driven.and_then(|texts| detached.map(|()| texts)) {
        Ok(texts) => judged(animation, &node, &texts),
        Err(error) => failed(Verdict::Invalid, atomos_error::said(&error)),
    }
}

/// `runs` runs of `animation` driven, each one's trace; the first that
/// failed, said.
fn driven(
    animation: Animation,
    runs: u32,
    drive: &mut (impl Typing + Recording),
) -> Result<Vec<String>, Undriven> {
    let mut texts = Vec::new();
    for index in 1..=runs {
        let text = ran(animation, drive).map_err(|source| Undriven::Run { index, source })?;
        texts.push(text);
    }
    Ok(texts)
}

/// `strokes` pressed in order, up to the first refused: how many were,
/// and the refusal.
fn pressed(drive: &mut impl Typing, strokes: &[Stroke]) -> (usize, Result<(), injection::Error>) {
    for (index, &(code, down)) in strokes.iter().enumerate() {
        if let Err(error) = drive.press(code, down) {
            return (index, Err(error));
        }
    }
    (strokes.len(), Ok(()))
}

/// One run of `animation`: its trace. The recording is stopped and taken
/// away, and what the run opened closed, whatever failed.
fn ran(
    animation: Animation,
    drive: &mut (impl Typing + Recording),
) -> Result<String, injection::Error> {
    drive.record()?;
    let (opened, opening) = pressed(drive, animation.opening());
    let started = opening
        .and_then(|()| {
            drive.pause(animation.settling());
            drive.mark(&Marker::Trigger(animation.word().to_owned()))
        })
        .and_then(|()| pressed(drive, animation.starting()).1)
        .map(|()| drive.pause(animation.duration() + TAIL));
    let trace = drive.recorded();
    let mut closing = Vec::new();
    if started.is_err() {
        closing.extend_from_slice(animation.finishing(opened));
    }
    if started.is_ok() || animation.toggled(opened) {
        closing.extend_from_slice(animation.closing());
    }
    let (_, closed) = pressed(drive, &closing);
    drive.pause(REST);
    let text = started.and(trace)?;
    closed.map(|()| text)
}

/// The runs' traces, `texts`, judged one by one and together.
fn judged(animation: Animation, node: &str, texts: &[String]) -> Conclusion {
    let settings = run::Settings::lasting(nanoseconds(animation.duration()));
    let mut runs = Vec::new();
    for (index, text) in (1..).zip(texts) {
        match trace::read(text) {
            Ok(read) => runs.push(run::judged(&read, &settings)),
            Err(error) => {
                return record(
                    animation,
                    Verdict::Invalid,
                    Vec::new(),
                    vec![format!(
                        "run {index}'s trace does not read: {}",
                        atomos_error::said(&error)
                    )],
                );
            }
        }
    }
    let judgement = batch::judged(&runs, Policy::Gated, None);
    let mut evidence = vec![
        format!(
            "the virtual keyboard was read by the compositor as {node}; {}",
            animation.source()
        ),
        "each frame of the overview's passage redraws the whole output, the switcher's fade its component alone (D-36)".to_owned(),
    ];
    evidence.extend((1..).zip(&runs).map(|(index, run)| said(index, run)));
    evidence.extend(judgement.findings.iter().map(ToString::to_string));
    let verdict = if judgement.passed() {
        Verdict::Held
    } else if judgement.is_infrastructure_failure() {
        Verdict::Invalid
    } else {
        Verdict::Failed
    };
    record(
        animation,
        verdict,
        measures(animation, &judgement),
        evidence,
    )
}

/// Run `index`, said.
fn said(index: u32, run: &Run) -> String {
    match &run.verdict {
        run::Verdict::Valid(animation) => format!(
            "run {index}: {} new frames over {} blanks, {} dropped, the first {} us after the trigger, the median slack {} us",
            animation.frames,
            animation.blanks,
            animation.dropped,
            animation.first_frame_ns / 1_000,
            animation
                .slack(atomos_statistics::Level::MEDIAN)
                .unwrap_or(0)
                / 1_000
        ),
        run::Verdict::Invalid(invalidities) => format!(
            "run {index} does not count: {}",
            invalidities
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        ),
        run::Verdict::Failed(unmet) => format!(
            "run {index}'s scene failed: {}",
            unmet
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        ),
    }
}

/// The batch's numbers.
fn measures(animation: Animation, judgement: &Judgement) -> Vec<Measure> {
    let count = |value: usize| i64::try_from(value).unwrap_or(i64::MAX);
    let total = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
    let mut measures = vec![
        Measure::new("runs", count(judgement.runs), Unit::Count),
        Measure::new("valid-runs", count(judgement.valid), Unit::Count),
        Measure::new("invalid-runs", count(judgement.invalid), Unit::Count),
        Measure::new("failed-runs", count(judgement.failed), Unit::Count),
        Measure::new("frames", total(judgement.frames), Unit::Count),
        Measure::new("dropped", total(judgement.dropped), Unit::Count),
        Measure::new(
            "runs-with-drop",
            count(judgement.runs_with_drop),
            Unit::Count,
        ),
        Measure::new("marginal", total(judgement.marginal), Unit::Count),
        Measure::new(
            "duration",
            nanoseconds(animation.duration()),
            Unit::Nanoseconds,
        ),
    ];
    measures.extend(
        [
            ("first-frame-p95", judgement.first_frame_p95_ns),
            (
                "first-frame-budget",
                judgement.refresh_ns.map(|refresh| 2 * refresh),
            ),
            ("slack-median", judgement.slack_median_ns),
            ("refresh", judgement.refresh_ns),
        ]
        .into_iter()
        .filter_map(|(name, value)| {
            value.map(|value| Measure::new(name, value, Unit::Nanoseconds))
        }),
    );
    measures
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_frametrace::marker::Marker;
    use atomos_frametrace::scene::Scene;
    use atomos_syscall::uinput::{KEY_LEFT_ALT, KEY_LEFT_META, KEY_TAB};
    use atomos_test_record::{Conclusion, Verdict};

    use super::{Animation, REQUIREMENTS, RUNS, measured, run};
    use crate::command::Settings;
    use crate::injection::{self, Drive, Recording, Typing};
    use crate::machine::Machine;

    /// How the keyboard's attaching ends.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Attach {
        Read,
        Unread,
        Nodeless,
    }

    /// A machine the claim drives by script: each recording's trace taken
    /// in turn, the `refused`th key press refused, and every call noted.
    #[derive(Debug)]
    struct Keyed {
        traces: Vec<String>,
        attach: Attach,
        refused: Option<usize>,
        refuse_record: bool,
        refuse_detach: bool,
        presses: usize,
        asked: Vec<String>,
    }

    impl Keyed {
        fn new(traces: Vec<String>) -> Self {
            Self {
                traces,
                attach: Attach::Read,
                refused: None,
                refuse_record: false,
                refuse_detach: false,
                presses: 0,
                asked: Vec::new(),
            }
        }
    }

    impl Drive for Keyed {
        fn detach(&mut self) -> Result<(), injection::Error> {
            self.asked.push("detach".to_owned());
            if self.refuse_detach {
                return Err(injection::Error::NoNode("input9".to_owned()));
            }
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            self.asked.push(format!("pause {}", duration.as_micros()));
        }
    }

    impl Typing for Keyed {
        fn attach_keyboard(&mut self) -> Result<String, injection::Error> {
            self.asked.push("attach".to_owned());
            match self.attach {
                Attach::Read => Ok("/dev/input/event22".to_owned()),
                Attach::Unread => Err(injection::Error::Unread {
                    node: "/dev/input/event22".to_owned(),
                }),
                Attach::Nodeless => Err(injection::Error::NoNode("input9".to_owned())),
            }
        }

        fn press(&mut self, code: u16, pressed: bool) -> Result<(), injection::Error> {
            self.presses += 1;
            self.asked.push(format!("key {code} {pressed}"));
            if self.refused == Some(self.presses) {
                return Err(injection::Error::Detached);
            }
            Ok(())
        }
    }

    impl Recording for Keyed {
        fn record(&mut self) -> Result<(), injection::Error> {
            self.asked.push("record".to_owned());
            if self.refuse_record {
                return Err(injection::Error::Detached);
            }
            Ok(())
        }

        fn mark(&mut self, marker: &Marker) -> Result<(), injection::Error> {
            self.asked.push(format!("mark {marker:?}"));
            Ok(())
        }

        fn recorded(&mut self) -> Result<String, injection::Error> {
            self.asked.push("recorded".to_owned());
            Ok(self.traces.remove(0))
        }
    }

    /// A run's trace: a frame at each of the animation's blanks `frames`
    /// says, committed 4 ms before it.
    fn trace(frames: &[bool]) -> String {
        Scene::animation(frames, 4_000, 50).text()
    }

    /// `key` pressed and let go, as the script notes it.
    fn stroke(key: u16) -> [String; 2] {
        [format!("key {key} true"), format!("key {key} false")]
    }

    fn measure(record: &Conclusion, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    }

    /// Positive: an overview whose windows move at every refresh, three
    /// runs; and the keys each run presses -- the recorder started first,
    /// Super held over the trigger, let go after it, the recording kept
    /// past the animation's end, and Super pressed again to leave.
    #[test]
    fn an_overview_drawn_at_every_refresh_holds_and_is_left_as_it_was_found() {
        let mut keyed = Keyed::new(vec![trace(&[true; 16]); 3]);
        let record = measured(Animation::Overview, 3, &mut keyed);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "overview");
        assert_eq!(record.requirements, REQUIREMENTS.map(str::to_owned));
        assert_eq!(measure(&record, "valid-runs"), Some(3));
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(measure(&record, "duration"), Some(250_000_000));
        assert_eq!(measure(&record, "refresh"), Some(16_667_000));
        assert_eq!(measure(&record, "first-frame-budget"), Some(33_334_000));
        assert_eq!(measure(&record, "first-frame-p95"), Some(16_567_000));
        assert_eq!(measure(&record, "slack-median"), Some(4_000_000));
        let meta = stroke(KEY_LEFT_META);
        assert_eq!(
            keyed.asked[..11],
            [
                "attach",
                "record",
                &meta[0],
                "pause 0",
                "mark Trigger(\"overview\")",
                &meta[1],
                "pause 350000",
                "recorded",
                &meta[0],
                &meta[1],
                "pause 1000000",
            ]
        );
        assert_eq!(keyed.asked.len(), 1 + 3 * 10 + 1);
        assert_eq!(keyed.asked.last().map(String::as_str), Some("detach"));
        assert!(
            record.evidence[0].starts_with(
                "the virtual keyboard was read by the compositor as /dev/input/event22; Super let go"
            ),
            "{record:?}"
        );
        assert!(record.evidence[1].contains("(D-36)"));
        assert_eq!(
            record.evidence[2],
            "run 1: 15 new frames over 15 blanks, 0 dropped, the first 16567 us after the trigger, the median slack 4000 us"
        );
    }

    /// The switcher's run: Alt held and Tab, the popup waited for, the
    /// trigger, Alt let go; then a quick Alt+Tab chooses back the window
    /// that was in front. A blank without a frame in its fade fails it.
    #[test]
    fn a_switcher_s_fade_that_drops_a_frame_fails_and_its_window_is_chosen_back() {
        let mut keyed = Keyed::new(vec![trace(&[true, true, false, true, true, true])]);
        let record = measured(Animation::WindowSwitcher, 1, &mut keyed);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(record.claim, "window-switcher");
        assert_eq!(measure(&record, "dropped"), Some(1));
        assert_eq!(measure(&record, "runs-with-drop"), Some(1));
        assert_eq!(measure(&record, "duration"), Some(100_000_000));
        let (alt, tab) = (stroke(KEY_LEFT_ALT), stroke(KEY_TAB));
        assert_eq!(
            keyed.asked,
            [
                "attach",
                "record",
                &alt[0],
                &tab[0],
                &tab[1],
                "pause 400000",
                "mark Trigger(\"window-switcher\")",
                &alt[1],
                "pause 200000",
                "recorded",
                &alt[0],
                &tab[0],
                &tab[1],
                &alt[1],
                "pause 1000000",
                "detach",
            ]
        );
        assert!(record.evidence[0].contains("POPUP_FADE_OUT_TIME"));
        assert!(record.evidence[2].contains(", 1 dropped,"), "{record:?}");
        assert_eq!(record.evidence[3], "1 frames were dropped in 1 runs");
    }

    /// Negative: frames that stop early -- two where the fade asks six, as
    /// a switcher that raises the chosen window and fades nothing shows --
    /// fail the scene, which is said.
    #[test]
    fn two_frames_where_the_fade_asks_six_are_a_failed_scene() {
        let mut keyed = Keyed::new(vec![trace(&[true, true])]);
        let record = measured(Animation::WindowSwitcher, 1, &mut keyed);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "failed-runs"), Some(1));
        assert_eq!(measure(&record, "first-frame-p95"), None);
        assert!(
            record.evidence[2]
                .starts_with("run 1's scene failed: the animation's frames spanned 2 blanks"),
            "{record:?}"
        );
    }

    /// Runs whose recording is no measure -- its stop is not in it -- are
    /// too few to judge: the claim is invalid, never failed.
    #[test]
    fn too_few_valid_runs_make_the_claim_invalid() {
        let mut unstopped = trace(&[true; 16])
            .lines()
            .filter(|line| !line.contains("frametrace stop"))
            .collect::<Vec<_>>()
            .join("\n");
        unstopped.push('\n');
        let mut keyed = Keyed::new(vec![unstopped, trace(&[true; 16])]);
        let record = measured(Animation::Overview, 2, &mut keyed);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(measure(&record, "invalid-runs"), Some(1));
        assert_eq!(
            record.evidence[2],
            "run 1 does not count: the recording's stop is not in the trace"
        );
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("1 of 2 runs were valid, and nine tenths must be for the frames to be judged")
        );
        let mut unread = Keyed::new(vec!["no trace\n".to_owned()]);
        let record = measured(Animation::Overview, 1, &mut unread);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(record.evidence[0].starts_with("run 1's trace does not read: "));
    }

    /// No compositor reads the keyboard, or no `/dev/uinput`: unmet. A
    /// keyboard sysfs names no node for: invalid. Nothing is pressed.
    #[test]
    fn a_keyboard_no_compositor_reads_leaves_the_claim_unmet() {
        let mut unread = Keyed::new(Vec::new());
        unread.attach = Attach::Unread;
        let record = measured(Animation::Overview, 1, &mut unread);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "the virtual keyboard was not attached: no compositor opened /dev/input/event22 within 10 s"
            ]
        );
        assert_eq!(unread.asked, ["attach"]);
        let mut nodeless = Keyed::new(Vec::new());
        nodeless.attach = Attach::Nodeless;
        assert_eq!(
            measured(Animation::WindowSwitcher, 1, &mut nodeless).verdict,
            Verdict::Invalid
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let record = run(Animation::Overview, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(record.evidence[0].contains("/dev/uinput could not be opened"));
        assert_eq!(RUNS, 10);
    }

    /// The trigger's key refused: the recording is still stopped, the
    /// run finished -- Super let go, which opens the overview -- and closed
    /// as a whole run is; no Escape. The claim is invalid.
    #[test]
    fn a_run_that_fails_half_way_stops_its_recording_and_is_finished() {
        let mut keyed = Keyed::new(vec![trace(&[true; 16])]);
        keyed.refused = Some(2);
        let record = measured(Animation::Overview, 3, &mut keyed);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            ["run 1 was not driven and recorded: no device is attached"]
        );
        let meta = stroke(KEY_LEFT_META);
        assert_eq!(
            keyed.asked,
            [
                "attach",
                "record",
                &meta[0],
                "pause 0",
                "mark Trigger(\"overview\")",
                &meta[1],
                "recorded",
                &meta[1],
                &meta[0],
                &meta[1],
                "pause 1000000",
                "detach",
            ]
        );
        // Super's press refused: nothing is held, so nothing is let go.
        let mut unpressed = Keyed::new(vec![trace(&[true; 16])]);
        unpressed.refused = Some(1);
        let record = measured(Animation::Overview, 1, &mut unpressed);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            unpressed.asked,
            [
                "attach",
                "record",
                &meta[0],
                "recorded",
                "pause 1000000",
                "detach"
            ]
        );
        // The recorder refused: nothing is pressed.
        let mut unrecorded = Keyed::new(Vec::new());
        unrecorded.refuse_record = true;
        let record = measured(Animation::WindowSwitcher, 1, &mut unrecorded);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(unrecorded.asked, ["attach", "record", "detach"]);
    }

    /// A switch that failed before Tab: Alt alone let go, nothing chosen
    /// back. After Tab's press: Tab and Alt let go, which ends the switch,
    /// and the quick Alt+Tab chooses back the window that was in front.
    #[test]
    fn a_switch_refused_half_way_is_ended_and_chosen_back_only_where_tab_started_it() {
        let (alt, tab) = (stroke(KEY_LEFT_ALT), stroke(KEY_TAB));
        let mut before_tab = Keyed::new(vec![trace(&[true; 8])]);
        before_tab.refused = Some(2);
        let record = measured(Animation::WindowSwitcher, 1, &mut before_tab);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            before_tab.asked,
            [
                "attach",
                "record",
                &alt[0],
                &tab[0],
                "recorded",
                &alt[1],
                "pause 1000000",
                "detach",
            ]
        );
        let mut tab_held = Keyed::new(vec![trace(&[true; 8])]);
        tab_held.refused = Some(3);
        let record = measured(Animation::WindowSwitcher, 1, &mut tab_held);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            tab_held.asked,
            [
                "attach",
                "record",
                &alt[0],
                &tab[0],
                &tab[1],
                "recorded",
                &tab[1],
                &alt[1],
                &alt[0],
                &tab[0],
                &tab[1],
                &alt[1],
                "pause 1000000",
                "detach",
            ]
        );
    }

    /// The keys that close a run refused, or the keyboard not taken away:
    /// the claim is invalid, its trace unjudged.
    #[test]
    fn a_run_not_closed_or_a_keyboard_not_taken_away_is_invalid() {
        let mut unclosed = Keyed::new(vec![trace(&[true; 16])]);
        unclosed.refused = Some(3);
        let record = measured(Animation::Overview, 1, &mut unclosed);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            ["run 1 was not driven and recorded: no device is attached"]
        );
        // The closing key refused, the rest of the closing is not pressed:
        // the device that refused one key takes no other.
        let meta = stroke(KEY_LEFT_META);
        assert_eq!(unclosed.asked[8..], [&meta[0], "pause 1000000", "detach"]);
        let mut kept = Keyed::new(vec![trace(&[true; 16])]);
        kept.refuse_detach = true;
        let record = measured(Animation::Overview, 1, &mut kept);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            [
                "the virtual keyboard was not taken away: /sys/class/input/input9 names no event node"
            ]
        );
    }
}
