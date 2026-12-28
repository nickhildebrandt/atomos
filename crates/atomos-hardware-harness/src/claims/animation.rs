// SPDX-License-Identifier: Apache-2.0

//! `overview`, `overview-pointer` and `window-switcher`: the shell's two
//! keyboard animations, the overview's also with the pointer moving, run
//! at the display rate on the laptop's own panel -- no dropped frame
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
//! **The duration** judged is the compositor's own: the desktop's one
//! duration, 200 ms (`atomos_motion`, decision 0257), which the overview's
//! passage and the switcher's fade take -- never gnome-shell's, which the
//! compositor does not keep. **Where it starts** is the compositor's rule
//! too, a field of its row ([`Desktop::start`]): atomos's passage starts
//! at the presentation of its first frame, which shows the start and
//! changes nothing, so the run is judged from the blank before its first
//! new frame to the first blank at or after the duration past it -- the
//! passage's last changed frame -- every blank of it judged, a blank
//! without a new frame a frame dropped, and none after its end, which
//! shows nothing of it (`atomos_frametrace::run::Start::FirstFrame`). A
//! window from the trigger would leave the passage's last blank or two
//! unjudged where its first frame came a refresh or two after the
//! trigger. Where that first new frame came a refresh late itself, the
//! window ends a refresh late with it, as the passage does, which counts
//! that lateness out: the late frame is the first frame's time, gated on
//! its own, and no frame dropped. Where an idle display's trace holds no
//! blank before that frame -- the vblank interrupt not running at rest --
//! the blank a refresh before it is taken, never the frame's own, which
//! judged a blank after the passage's end (roadmap M22.614: 179 of the
//! 230 drops counted in the 399 openings on the test laptop whose frame
//! records were whole, 2026-12-26).
//! (The overview's records of the GNOME comparison
//! night, 2026-12-25, were judged over 250 ms: their five passages short of
//! a frame fit, by the arithmetic of their first frames, a frame lost in
//! the 50 ms after their passage's end -- consistent, not proven, for
//! their traces were not kept.)
//!
//! **The overview**: Super let go opens it -- the compositor toggles the
//! overview on Super's release, not its press, so the trigger is marked
//! between the two -- and the windows move to their slots on the
//! desktop's move curve (ease-out cubic); Super pressed and let go again
//! leaves it.
//!
//! **The window switcher**: the animation measured is its popup's fade-out
//! on Alt's release, on the desktop's fade curve. Alt held and Tab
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
//! **The overview with the pointer moving** (`overview-pointer`): the
//! overview's run, with a virtual pointer attached beside the keyboard and
//! moved [`MOTION_GAP`] after each move before it through the passage and
//! its tail -- a mouse of about 1000 Hz, the fastest the compositor is
//! given; the sleeps' overshoot makes it a little slower, and the 300
//! moves a little longer than the passage and the tail, which the
//! recording then covers -- so that the cursor plane's commits of the
//! pointer's moves fall in every refresh of the passage (decision 0289,
//! amended 2026-12-28; roadmap M22.721, block cursorcarry). It is judged
//! as the overview is: a move of the pointer that cost the passage a
//! refresh is a frame dropped. In the compositor's model of the screen
//! the passage lost no refresh to the pointer before that block's mend
//! either (its frames are dispatched at the flip): the claim guards the
//! laptop's own timing, which the model does not have, and shows no
//! change of the mend's.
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

use crate::command::Settings;
use crate::injection::{self, Blanks, Device, Hardware, Pointing, Recording, Typing};
use crate::input::Uinput;
use crate::machine::Machine;
use crate::pace::Wall;
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// The requirements the claims trace to.
pub const REQUIREMENTS: [&str; 9] = [
    "R22.53", "FL-3", "FL-20", "FL-21", "FL-22", "D-36", "M22.33", "0225", "0263",
];

/// What `overview-pointer` traces to besides: the pointer on the cursor
/// plane, committed at the latch's deadline, never at a drawn frame's cost.
pub const MOVING_REQUIREMENTS: [&str; 2] = ["0289", "M22.721"];

/// How long after each move the next is sent while `overview-pointer`'s
/// passage runs: a mouse of about 1000 Hz.
pub const MOTION_GAP: Duration = Duration::from_millis(1);

/// The runs of an animation where the run names none: half the desktop
/// suites' batch of twenty (FL-3), a minute of the laptop's.
pub const RUNS: u32 = 10;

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

/// A desktop whose animations the claims judge: the program its
/// compositor runs, found among the machine's processes, and how long its
/// compositor's overview passage and switcher fade take, with where those
/// durations are its own. A desktop the table does not hold is not
/// judged: no animation is held to a duration its desktop was not said to
/// take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Desktop {
    /// Its name, as the record says it.
    pub name: &'static str,
    /// The program its compositor runs.
    pub compositor: &'static str,
    /// How long its overview's passage takes from its first frame.
    pub overview: Duration,
    /// How long its switcher's popup takes to fade out.
    pub fade: Duration,
    /// Where those durations are its compositor's.
    pub source: &'static str,
    /// Where its compositor counts an animation's duration from.
    pub start: run::Start,
}

/// atomos's desktop: the overview's passage and the switcher's fade both
/// take the desktop's one duration.
pub const ATOMOS: Desktop = Desktop {
    name: "atomos",
    compositor: session::COMPOSITOR,
    overview: ONE_DURATION,
    fade: ONE_DURATION,
    source: "the desktop's one duration (atomos_motion, decision 0257)",
    start: run::Start::FirstFrame,
};

/// The desktop's one duration (`atomos_motion`, decision 0257).
const ONE_DURATION: Duration = Duration::from_micros(atomos_motion::MICROSECONDS.unsigned_abs());

/// Every desktop the claims judge.
pub const DESKTOPS: [Desktop; 1] = [ATOMOS];

/// The desktop `machine` runs, by its compositor's program: the one of
/// [`DESKTOPS`] whose compositor runs.
///
/// # Errors
///
/// [`Error::NotOneKnown`]: no compositor of theirs runs, or those of
/// several do, whose keys would reach either.
pub fn desktop(machine: &Machine) -> Result<Desktop, Error> {
    let found: Vec<&Desktop> = DESKTOPS
        .iter()
        .filter(|desktop| !session::running(machine, desktop.compositor).is_empty())
        .collect();
    match found[..] {
        [one] => Ok(*one),
        _ => Err(Error::NotOneKnown {
            running: found.len(),
        }),
    }
}

/// Why a machine's animations are not judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not exactly one compositor of the desktops the claims know runs.
    #[error(
        "the compositor of exactly one desktop whose durations the claims know must run ({known}), and {running} run: no animation is judged by a duration its desktop was not said to take",
        known = known()
    )]
    NotOneKnown {
        /// How many of them run.
        running: usize,
    },
}

/// The desktops the claims know, each with its compositor's program.
fn known() -> String {
    DESKTOPS
        .iter()
        .map(|desktop| format!("{}, {}", desktop.name, desktop.compositor))
        .collect::<Vec<_>>()
        .join("; ")
}

/// A shell animation a key starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Animation {
    /// The activities overview opened by Super.
    Overview,
    /// The overview opened by Super with the pointer moving through its
    /// passage.
    OverviewPointer,
    /// The window switcher's popup faded out by Alt's release.
    WindowSwitcher,
}

impl Animation {
    /// The claim's word, which is also its trigger's name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::OverviewPointer => "overview-pointer",
            Self::WindowSwitcher => "window-switcher",
        }
    }

    /// Whether the pointer moves through the passage.
    #[must_use]
    pub const fn moves_pointer(self) -> bool {
        matches!(self, Self::OverviewPointer)
    }

    /// The requirements its claim traces to.
    fn requirements(self) -> Vec<String> {
        let besides: &[&str] = if self.moves_pointer() {
            &MOVING_REQUIREMENTS
        } else {
            &[]
        };
        REQUIREMENTS
            .iter()
            .chain(besides)
            .map(|requirement| (*requirement).to_owned())
            .collect()
    }

    /// How long the animation takes from its first frame on `desktop`.
    #[must_use]
    pub const fn duration(self, desktop: &Desktop) -> Duration {
        match self {
            Self::Overview | Self::OverviewPointer => desktop.overview,
            Self::WindowSwitcher => desktop.fade,
        }
    }

    /// The keys that lead up to the trigger.
    const fn opening(self) -> &'static [Stroke] {
        match self {
            Self::Overview | Self::OverviewPointer => &[(KEY_LEFT_META, true)],
            Self::WindowSwitcher => &[(KEY_LEFT_ALT, true), (KEY_TAB, true), (KEY_TAB, false)],
        }
    }

    /// The wait after them, for what they show to settle.
    const fn settling(self) -> Duration {
        match self {
            Self::Overview | Self::OverviewPointer => Duration::ZERO,
            Self::WindowSwitcher => SHOWING,
        }
    }

    /// The key that starts the animation, at once after its trigger.
    const fn starting(self) -> &'static [Stroke] {
        match self {
            Self::Overview | Self::OverviewPointer => &[(KEY_LEFT_META, false)],
            Self::WindowSwitcher => &[(KEY_LEFT_ALT, false)],
        }
    }

    /// The keys that close what a run opened: the overview left, the window
    /// that was in front chosen back.
    const fn closing(self) -> &'static [Stroke] {
        match self {
            Self::Overview | Self::OverviewPointer => {
                &[(KEY_LEFT_META, true), (KEY_LEFT_META, false)]
            }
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
            (Self::Overview | Self::OverviewPointer, _) | (Self::WindowSwitcher, 1 | 3..) => {
                self.starting()
            }
            (Self::WindowSwitcher, 2) => &[(KEY_TAB, false), (KEY_LEFT_ALT, false)],
        }
    }

    /// Whether the keys that let go what `opened` opening keys held open
    /// something the closing keys must close: the overview, once Super was
    /// pressed; a switch, once Tab was.
    const fn toggled(self, opened: usize) -> bool {
        match self {
            Self::Overview | Self::OverviewPointer => opened >= 1,
            Self::WindowSwitcher => opened >= 2,
        }
    }

    /// What starts it on `desktop` and how long it is given, said.
    fn source(self, desktop: &Desktop) -> String {
        let (what, duration, after) = match self {
            Self::Overview => (
                "Super let go opens the overview, whose windows move to their slots",
                desktop.overview,
                "",
            ),
            Self::OverviewPointer => (
                "Super let go opens the overview, whose windows move to their slots",
                desktop.overview,
                "; the virtual pointer moved every millisecond through the passage and its tail",
            ),
            Self::WindowSwitcher => (
                "Alt let go ends the switch, whose popup fades out",
                desktop.fade,
                "; it showed 150 ms after Tab without a fade-in, so the fade is the switch's animation",
            ),
        };
        format!(
            "the desktop: {} ({}); {what} in {} ms from its first frame, {}{after}",
            desktop.name,
            desktop.compositor,
            duration.as_millis(),
            desktop.source
        )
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
    /// The virtual keyboard, or the pointer, stayed.
    #[error("the virtual devices were not taken away")]
    Kept(#[source] injection::Error),
}

/// The claim asked of the machine: of the desktop it runs, and of none
/// the claims do not know.
#[must_use]
pub fn run(animation: Animation, machine: &Machine, settings: &Settings) -> Record {
    let desktop = match desktop(machine) {
        Ok(desktop) => desktop,
        Err(error) => return refused(animation, &error),
    };
    let mut drive = Hardware::new(machine, Uinput::of(machine), Wall);
    measured(
        animation,
        &desktop,
        settings.samples.unwrap_or(RUNS),
        &mut drive,
    )
}

/// The claim for `animation` not asked, for `error`: nothing pressed.
#[must_use]
pub fn refused(animation: Animation, error: &Error) -> Record {
    record(
        animation,
        Verdict::Unmet,
        Vec::new(),
        vec![atomos_error::said(error)],
    )
}

/// A record of the claim for `animation` with `verdict`, `measures` and
/// `evidence`.
fn record(
    animation: Animation,
    verdict: Verdict,
    measures: Vec<Measure>,
    evidence: Vec<String>,
) -> Record {
    Record {
        claim: animation.word().to_owned(),
        requirements: animation.requirements(),
        verdict,
        measures,
        evidence,
    }
}

/// `duration` in nanoseconds.
fn nanoseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

/// The claim for `animation` on `desktop` measured through `drive`:
/// `runs` runs.
pub fn measured(
    animation: Animation,
    desktop: &Desktop,
    runs: u32,
    drive: &mut (impl Typing + Recording + Pointing),
) -> Record {
    let failed = |verdict, why: String| record(animation, verdict, Vec::new(), vec![why]);
    let unattached = |what: &str, error: &injection::Error| {
        let verdict = if error.absent() {
            Verdict::Unmet
        } else {
            Verdict::Invalid
        };
        failed(
            verdict,
            format!(
                "the virtual {what} was not attached: {}",
                atomos_error::said(error)
            ),
        )
    };
    let node = match drive.attach_keyboard() {
        Ok(node) => node,
        Err(error) => return unattached("keyboard", &error),
    };
    if animation.moves_pointer()
        && let Err(error) = drive.attach(Device::Pointer)
    {
        // The keyboard is taken away with it; what that answered is said
        // after the pointer's refusal, which decides the verdict.
        let mut refused = unattached("pointer", &error);
        if let Err(kept) = drive.detach() {
            refused
                .evidence
                .push(atomos_error::said(&Undriven::Kept(kept)));
        }
        return refused;
    }
    let driven = driven(animation, desktop, runs, drive);
    let detached = drive.detach().map_err(Undriven::Kept);
    match driven.and_then(|texts| detached.map(|()| texts)) {
        Ok(texts) => judged(animation, desktop, &node, &texts),
        Err(error) => failed(Verdict::Invalid, atomos_error::said(&error)),
    }
}

/// `runs` runs of `animation` driven, each one's trace; the first that
/// failed, said.
fn driven(
    animation: Animation,
    desktop: &Desktop,
    runs: u32,
    drive: &mut (impl Typing + Recording + Pointing),
) -> Result<Vec<String>, Undriven> {
    let mut texts = Vec::new();
    for index in 1..=runs {
        let text =
            ran(animation, desktop, drive).map_err(|source| Undriven::Run { index, source })?;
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
    desktop: &Desktop,
    drive: &mut (impl Typing + Recording + Pointing),
) -> Result<String, injection::Error> {
    drive.record(Blanks::Every)?;
    let (opened, opening) = pressed(drive, animation.opening());
    let started = opening
        .and_then(|()| {
            drive.pause(animation.settling());
            drive.mark(&Marker::Trigger(animation.word().to_owned()))
        })
        .and_then(|()| pressed(drive, animation.starting()).1);
    let keyed = started.is_ok();
    let passed = started.and_then(|()| passage(animation, desktop, drive));
    let trace = drive.recorded();
    let mut closing = Vec::new();
    if !keyed {
        closing.extend_from_slice(animation.finishing(opened));
    }
    if keyed || animation.toggled(opened) {
        closing.extend_from_slice(animation.closing());
    }
    let (_, closed) = pressed(drive, &closing);
    drive.pause(REST);
    let text = passed.and(trace)?;
    closed.map(|()| text)
}

/// The animation's duration and [`TAIL`] waited out after its key; where
/// it moves the pointer, as that many moves [`MOTION_GAP`] apart, each
/// after its gap, up to the first refused.
fn passage(
    animation: Animation,
    desktop: &Desktop,
    drive: &mut impl Pointing,
) -> Result<(), injection::Error> {
    let lasting = animation.duration(desktop) + TAIL;
    if !animation.moves_pointer() {
        drive.pause(lasting);
        return Ok(());
    }
    let moves = u32::try_from(lasting.as_micros() / MOTION_GAP.as_micros()).unwrap_or(u32::MAX);
    (0..moves).try_for_each(|index| {
        drive.pause(MOTION_GAP);
        drive.step(index)
    })
}

/// The runs' traces, `texts`, judged one by one and together.
fn judged(animation: Animation, desktop: &Desktop, node: &str, texts: &[String]) -> Record {
    let settings = run::Settings {
        start: desktop.start,
        ..run::Settings::lasting(nanoseconds(animation.duration(desktop)))
    };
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
            "the virtual keyboard was taken by the compositor as {node}; {}",
            animation.source(desktop)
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
        measures(animation.duration(desktop), &judgement),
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
fn measures(duration: Duration, judgement: &Judgement) -> Vec<Measure> {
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
        Measure::new("duration", nanoseconds(duration), Unit::Nanoseconds),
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

    use super::{
        ATOMOS, Animation, Error, MOVING_REQUIREMENTS, REQUIREMENTS, RUNS, desktop, measured, run,
    };
    use crate::command::Settings;
    use crate::injection::{self, Blanks, Device, Drive, Pointing, Recording, Typing};
    use crate::machine::Machine;
    use crate::record::{Record, Verdict};

    /// How the keyboard's attaching ends.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Attach {
        Read,
        Unread,
        Nodeless,
    }

    /// A machine the claim drives by script: each recording's trace taken
    /// in turn, the `refused`th key press refused, the pointer's attaching
    /// ending as `pointer` says and its step `refused_step` refused, and
    /// every call noted.
    #[derive(Debug)]
    struct Keyed {
        traces: Vec<String>,
        attach: Attach,
        pointer: Attach,
        refused_step: Option<u32>,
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
                pointer: Attach::Read,
                refused_step: None,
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
                    bound: injection::ATTACHING,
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

    impl Pointing for Keyed {
        fn attach(&mut self, device: Device) -> Result<String, injection::Error> {
            self.asked.push(format!("attach {device:?}"));
            match self.pointer {
                Attach::Read => Ok("/dev/input/event23".to_owned()),
                Attach::Unread => Err(injection::Error::Unread {
                    node: "/dev/input/event23".to_owned(),
                    bound: injection::ATTACHING,
                }),
                Attach::Nodeless => Err(injection::Error::NoNode("input10".to_owned())),
            }
        }

        fn step(&mut self, index: u32) -> Result<(), injection::Error> {
            self.asked.push(format!("step {index}"));
            if self.refused_step == Some(index) {
                return Err(injection::Error::Detached);
            }
            Ok(())
        }
    }

    impl Recording for Keyed {
        fn record(&mut self, blanks: Blanks) -> Result<(), injection::Error> {
            self.asked.push(format!("record {blanks:?}"));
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

    fn measure(record: &Record, name: &str) -> Option<i64> {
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
        let record = measured(Animation::Overview, &ATOMOS, 3, &mut keyed);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "overview");
        assert_eq!(record.requirements, REQUIREMENTS.map(str::to_owned));
        assert_eq!(measure(&record, "valid-runs"), Some(3));
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(measure(&record, "duration"), Some(200_000_000));
        assert_eq!(measure(&record, "refresh"), Some(16_667_000));
        assert_eq!(measure(&record, "first-frame-budget"), Some(33_334_000));
        assert_eq!(measure(&record, "first-frame-p95"), Some(16_567_000));
        assert_eq!(measure(&record, "slack-median"), Some(4_000_000));
        let meta = stroke(KEY_LEFT_META);
        assert_eq!(
            keyed.asked[..11],
            [
                "attach",
                "record Every",
                &meta[0],
                "pause 0",
                "mark Trigger(\"overview\")",
                &meta[1],
                "pause 300000",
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
                "the virtual keyboard was taken by the compositor as /dev/input/event22; the desktop: atomos (/usr/lib/atomos/atomos-compositor); Super let go"
            ),
            "{record:?}"
        );
        assert!(record.evidence[1].contains("(D-36)"));
        assert_eq!(
            record.evidence[2],
            "run 1: 12 new frames over 12 blanks, 0 dropped, the first 16567 us after the trigger, the median slack 4000 us"
        );
    }

    /// Verifies: FL-3, M22.401. Technique: partition. Oracle:
    /// specification.
    ///
    /// Positive: a passage of the desktop's one duration from its first
    /// frame, after which nothing changes on the screen -- the tail that
    /// gnome-shell's 250 ms counted as dropped frames on the GNOME
    /// comparison night -- holds: no blank after the passage's end is
    /// judged.
    #[test]
    fn a_passage_of_the_one_duration_with_nothing_after_it_holds() {
        // The trace's blanks from the third, the first after the trigger:
        // twelve of them up to the trigger and the one duration.
        let mut keyed = Keyed::new(vec![trace(&[true; 12])]);
        let record = measured(Animation::Overview, &ATOMOS, 1, &mut keyed);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(
            record.evidence[2],
            "run 1: 12 new frames over 12 blanks, 0 dropped, the first 16567 us after the trigger, the median slack 4000 us"
        );
    }

    /// Verifies: FL-3, M22.401. Technique: partition. Oracle:
    /// specification.
    ///
    /// Negative, its breaker: one blank inside the passage without a new
    /// frame -- the next frame latched a refresh late -- is a frame dropped,
    /// and the claim fails, whatever comes after the passage.
    #[test]
    fn a_blank_inside_the_passage_without_a_frame_fails_the_overview() {
        let mut frames = vec![true; 16];
        frames[6] = false;
        let mut keyed = Keyed::new(vec![trace(&frames)]);
        let record = measured(Animation::Overview, &ATOMOS, 1, &mut keyed);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(1));
        assert_eq!(measure(&record, "runs-with-drop"), Some(1));
        assert!(
            record.evidence[2].contains("11 new frames over 12 blanks, 1 dropped"),
            "{record:?}"
        );
    }

    /// Verifies: FL-3, M22.401. Technique: boundary. Oracle:
    /// specification.
    ///
    /// Negative, the breaker of a window from the trigger: atomos's
    /// passage counts from its first frame's presentation -- here the
    /// blank after the trigger's, its first new frame a blank later -- so
    /// its last changed blank lies past the trigger and the duration; no
    /// new frame there is a frame dropped, which atomos's row judges.
    #[test]
    fn a_frame_dropped_at_the_passage_s_last_blank_fails_the_overview() {
        let frames = [vec![false], vec![true; 11], vec![false], vec![true; 2]].concat();
        let mut keyed = Keyed::new(vec![trace(&frames)]);
        let record = measured(Animation::Overview, &ATOMOS, 1, &mut keyed);
        assert_eq!(ATOMOS.start, atomos_frametrace::run::Start::FirstFrame);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            record.evidence[2].contains("11 new frames over 12 blanks, 1 dropped"),
            "{record:?}"
        );
    }

    /// The switcher's run: Alt held and Tab, the popup waited for, the
    /// trigger, Alt let go; then a quick Alt+Tab chooses back the window
    /// that was in front. A blank without a frame in its fade fails it.
    #[test]
    fn a_switcher_s_fade_that_drops_a_frame_fails_and_its_window_is_chosen_back() {
        let mut frames = vec![true; 12];
        frames[2] = false;
        let mut keyed = Keyed::new(vec![trace(&frames)]);
        let record = measured(Animation::WindowSwitcher, &ATOMOS, 1, &mut keyed);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(record.claim, "window-switcher");
        assert_eq!(measure(&record, "dropped"), Some(1));
        assert_eq!(measure(&record, "runs-with-drop"), Some(1));
        assert_eq!(measure(&record, "duration"), Some(200_000_000));
        let (alt, tab) = (stroke(KEY_LEFT_ALT), stroke(KEY_TAB));
        assert_eq!(
            keyed.asked,
            [
                "attach",
                "record Every",
                &alt[0],
                &tab[0],
                &tab[1],
                "pause 400000",
                "mark Trigger(\"window-switcher\")",
                &alt[1],
                "pause 300000",
                "recorded",
                &alt[0],
                &tab[0],
                &tab[1],
                &alt[1],
                "pause 1000000",
                "detach",
            ]
        );
        assert!(
            record.evidence[0].ends_with(
                "Alt let go ends the switch, whose popup fades out in 200 ms from its first frame, the desktop's one duration (atomos_motion, decision 0257); it showed 150 ms after Tab without a fade-in, so the fade is the switch's animation"
            ),
            "{record:?}"
        );
        assert!(record.evidence[2].contains(", 1 dropped,"), "{record:?}");
        assert_eq!(record.evidence[3], "1 frames were dropped in 1 runs");
    }

    /// Negative: frames that stop early -- two where the fade asks ten, as
    /// a switcher that raises the chosen window and fades nothing shows --
    /// fail the scene, which is said.
    #[test]
    fn two_frames_where_the_fade_asks_ten_are_a_failed_scene() {
        let mut frames = [false; 12];
        frames[..2].fill(true);
        let mut keyed = Keyed::new(vec![trace(&frames)]);
        let record = measured(Animation::WindowSwitcher, &ATOMOS, 1, &mut keyed);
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
        let record = measured(Animation::Overview, &ATOMOS, 2, &mut keyed);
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
        let record = measured(Animation::Overview, &ATOMOS, 1, &mut unread);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(record.evidence[0].starts_with("run 1's trace does not read: "));
    }

    /// No compositor takes the keyboard, or no `/dev/uinput`: unmet. A
    /// keyboard sysfs names no node for: invalid. Nothing is pressed.
    #[test]
    fn a_keyboard_no_compositor_takes_leaves_the_claim_unmet() {
        let mut unread = Keyed::new(Vec::new());
        unread.attach = Attach::Unread;
        let record = measured(Animation::Overview, &ATOMOS, 1, &mut unread);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "the virtual keyboard was not attached: no compositor said it took /dev/input/event22 within 10s"
            ]
        );
        assert_eq!(unread.asked, ["attach"]);
        let mut nodeless = Keyed::new(Vec::new());
        nodeless.attach = Attach::Nodeless;
        assert_eq!(
            measured(Animation::WindowSwitcher, &ATOMOS, 1, &mut nodeless).verdict,
            Verdict::Invalid
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        running(&machine, &[("2999", ATOMOS.compositor)]);
        let record = run(Animation::Overview, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(record.evidence[0].contains("/dev/uinput could not be opened"));
        assert_eq!(RUNS, 10);
    }

    /// `pids` laid out in `machine`'s `/proc`, each running its program.
    fn running(machine: &Machine, pids: &[(&str, &str)]) {
        for (pid, program) in pids {
            std::fs::create_dir_all(machine.path(&format!("/proc/{pid}"))).expect("laid out");
            std::os::unix::fs::symlink(program, machine.path(&format!("/proc/{pid}/exe")))
                .expect("linked");
        }
    }

    /// Verifies: M22.401. Technique: partition. Oracle: specification
    /// (decision 0257).
    ///
    /// The desktop is the one whose compositor runs, and its durations
    /// are its compositor's own: atomos's the one duration of its motion
    /// for the overview and the switcher alike, said in the record.
    #[test]
    fn the_desktop_is_found_by_its_compositor_and_judged_by_its_own_durations() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        running(
            &machine,
            &[("17", "/usr/bin/bash"), ("2999", ATOMOS.compositor)],
        );
        assert_eq!(desktop(&machine), Ok(ATOMOS));
        for animation in [
            Animation::Overview,
            Animation::OverviewPointer,
            Animation::WindowSwitcher,
        ] {
            assert_eq!(
                animation.duration(&ATOMOS),
                Duration::from_millis(u64::from(atomos_motion::MILLISECONDS))
            );
        }
        let mut keyed = Keyed::new(vec![trace(&[true; 12])]);
        let record = measured(Animation::Overview, &ATOMOS, 1, &mut keyed);
        assert!(
            record.evidence[0].ends_with(
                "; the desktop: atomos (/usr/lib/atomos/atomos-compositor); Super let go opens the overview, whose windows move to their slots in 200 ms from its first frame, the desktop's one duration (atomos_motion, decision 0257)"
            ),
            "{record:?}"
        );
    }

    /// Verifies: M22.401. Technique: partition -- no known compositor,
    /// two processes of one. Oracle: specification.
    ///
    /// A machine that runs no compositor of a desktop the claims know is
    /// not judged by any duration: the claim is unmet and says so, and
    /// nothing is pressed (no keyboard is attached). Two processes of one
    /// compositor are one desktop.
    #[test]
    fn a_desktop_the_claims_do_not_know_is_not_judged() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        running(&machine, &[("40", "/usr/bin/weston")]);
        assert_eq!(desktop(&machine), Err(Error::NotOneKnown { running: 0 }));
        let record = run(Animation::WindowSwitcher, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "the compositor of exactly one desktop whose durations the claims know must run (atomos, /usr/lib/atomos/atomos-compositor), and 0 run: no animation is judged by a duration its desktop was not said to take"
            ]
        );
        assert_eq!(record.measures, []);
        running(
            &machine,
            &[("41", ATOMOS.compositor), ("42", ATOMOS.compositor)],
        );
        assert_eq!(desktop(&machine), Ok(ATOMOS));
    }

    /// The trigger's key refused: the recording is still stopped, the
    /// run finished -- Super let go, which opens the overview -- and closed
    /// as a whole run is; no Escape. The claim is invalid.
    #[test]
    fn a_run_that_fails_half_way_stops_its_recording_and_is_finished() {
        let mut keyed = Keyed::new(vec![trace(&[true; 16])]);
        keyed.refused = Some(2);
        let record = measured(Animation::Overview, &ATOMOS, 3, &mut keyed);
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
                "record Every",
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
        let record = measured(Animation::Overview, &ATOMOS, 1, &mut unpressed);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            unpressed.asked,
            [
                "attach",
                "record Every",
                &meta[0],
                "recorded",
                "pause 1000000",
                "detach"
            ]
        );
        // The recorder refused: nothing is pressed.
        let mut unrecorded = Keyed::new(Vec::new());
        unrecorded.refuse_record = true;
        let record = measured(Animation::WindowSwitcher, &ATOMOS, 1, &mut unrecorded);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(unrecorded.asked, ["attach", "record Every", "detach"]);
    }

    /// A switch that failed before Tab: Alt alone let go, nothing chosen
    /// back. After Tab's press: Tab and Alt let go, which ends the switch,
    /// and the quick Alt+Tab chooses back the window that was in front.
    #[test]
    fn a_switch_refused_half_way_is_ended_and_chosen_back_only_where_tab_started_it() {
        let (alt, tab) = (stroke(KEY_LEFT_ALT), stroke(KEY_TAB));
        let mut before_tab = Keyed::new(vec![trace(&[true; 8])]);
        before_tab.refused = Some(2);
        let record = measured(Animation::WindowSwitcher, &ATOMOS, 1, &mut before_tab);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            before_tab.asked,
            [
                "attach",
                "record Every",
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
        let record = measured(Animation::WindowSwitcher, &ATOMOS, 1, &mut tab_held);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            tab_held.asked,
            [
                "attach",
                "record Every",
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
        let record = measured(Animation::Overview, &ATOMOS, 1, &mut unclosed);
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
        let record = measured(Animation::Overview, &ATOMOS, 1, &mut kept);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            [
                "the virtual devices were not taken away: /sys/class/input/input9 names no event node"
            ]
        );
    }

    /// The moves a run of `overview-pointer` makes through its passage and
    /// tail, 300 ms, each after its millisecond, as the script notes them.
    fn moved(count: u32) -> Vec<String> {
        (0..count)
            .flat_map(|index| ["pause 1000".to_owned(), format!("step {index}")])
            .collect()
    }

    /// Verifies: REQ-TEST-882, M22.721. Technique: scenario. Oracle:
    /// specification (decision 0263, amended 2026-12-28).
    ///
    /// Positive: the overview with the pointer moving -- the pointer
    /// attached beside the keyboard, and moved every millisecond from
    /// Super's release through the passage and its tail, where the
    /// overview's run waits -- is judged as the overview is, and holds
    /// where every refresh of the passage has its frame; a blank without
    /// one fails it. The plain overview attaches no pointer.
    #[test]
    fn the_overview_with_the_pointer_moving_moves_it_every_millisecond_through_its_passage() {
        let mut keyed = Keyed::new(vec![trace(&[true; 16]); 2]);
        let record = measured(Animation::OverviewPointer, &ATOMOS, 2, &mut keyed);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "overview-pointer");
        assert_eq!(
            record.requirements,
            [&REQUIREMENTS[..], &MOVING_REQUIREMENTS[..]].concat()
        );
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(measure(&record, "duration"), Some(200_000_000));
        let meta = stroke(KEY_LEFT_META);
        let run: Vec<String> = [
            vec![
                "record Every".to_owned(),
                meta[0].clone(),
                "pause 0".to_owned(),
                "mark Trigger(\"overview-pointer\")".to_owned(),
                meta[1].clone(),
            ],
            moved(300),
            vec![
                "recorded".to_owned(),
                meta[0].clone(),
                meta[1].clone(),
                "pause 1000000".to_owned(),
            ],
        ]
        .concat();
        let whole = [
            vec!["attach".to_owned(), "attach Pointer".to_owned()],
            run.clone(),
            run,
            vec!["detach".to_owned()],
        ]
        .concat();
        assert_eq!(keyed.asked, whole);
        assert!(
            record.evidence[0].ends_with(
                "decision 0257); the virtual pointer moved every millisecond through the passage and its tail"
            ),
            "{record:?}"
        );
        let mut plain = Keyed::new(vec![trace(&[true; 16])]);
        measured(Animation::Overview, &ATOMOS, 1, &mut plain);
        assert!(
            !plain
                .asked
                .iter()
                .any(|asked| asked.starts_with("attach P"))
        );
        assert!(!plain.asked.iter().any(|asked| asked.starts_with("step")));
        let mut frames = vec![true; 16];
        frames[6] = false;
        let mut dropped = Keyed::new(vec![trace(&frames)]);
        let record = measured(Animation::OverviewPointer, &ATOMOS, 1, &mut dropped);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(1));
    }

    /// Verifies: REQ-TEST-823, REQ-TEST-882. Technique: decision-table,
    /// fault-injection. Oracle: specification.
    ///
    /// No compositor takes the pointer: unmet; one sysfs names no node
    /// for: invalid. Nothing is pressed or recorded either way, and the
    /// keyboard is taken away; where that is refused too, it is said after
    /// the pointer's refusal.
    #[test]
    fn a_pointer_not_attached_leaves_the_overview_unrun_and_the_keyboard_taken_away() {
        let mut unread = Keyed::new(Vec::new());
        unread.pointer = Attach::Unread;
        let record = measured(Animation::OverviewPointer, &ATOMOS, 1, &mut unread);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "the virtual pointer was not attached: no compositor said it took /dev/input/event23 within 10s"
            ]
        );
        assert_eq!(unread.asked, ["attach", "attach Pointer", "detach"]);
        let mut nodeless = Keyed::new(Vec::new());
        nodeless.pointer = Attach::Nodeless;
        nodeless.refuse_detach = true;
        let record = measured(Animation::OverviewPointer, &ATOMOS, 1, &mut nodeless);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            [
                "the virtual pointer was not attached: /sys/class/input/input10 names no event node",
                "the virtual devices were not taken away: /sys/class/input/input9 names no event node"
            ]
        );
    }

    /// Verifies: REQ-TEST-109, REQ-TEST-824, REQ-TEST-882. Technique:
    /// fault-injection. Oracle: specification.
    ///
    /// A move refused half-way through the passage: the recording is still
    /// stopped and the overview Super opened is left by the closing keys,
    /// with no key let go twice; the claim is invalid.
    #[test]
    fn a_move_refused_in_the_passage_stops_the_recording_and_leaves_the_overview() {
        let mut keyed = Keyed::new(vec![trace(&[true; 16])]);
        keyed.refused_step = Some(1);
        let record = measured(Animation::OverviewPointer, &ATOMOS, 3, &mut keyed);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            ["run 1 was not driven and recorded: no device is attached"]
        );
        let meta = stroke(KEY_LEFT_META);
        assert_eq!(
            keyed.asked[6..],
            [
                &meta[1],
                "pause 1000",
                "step 0",
                "pause 1000",
                "step 1",
                "recorded",
                &meta[0],
                &meta[1],
                "pause 1000000",
                "detach",
            ]
        );
    }
}
