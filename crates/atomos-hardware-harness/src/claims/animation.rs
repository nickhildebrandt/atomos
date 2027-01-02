// SPDX-License-Identifier: Apache-2.0

//! `overview`, `overview-pointer`, `window-switcher`, `workspace-switch`
//! and `workspace-swipe`: the shell's keyboard animations, the overview's
//! also with the pointer moving, and the workspaces' slide run at the
//! display rate on the laptop's own panel -- no dropped frame
//! at 60 Hz, the first frame within two refreshes of the key at the 95th
//! percentile (rules R22.53 and R20.3, desktop-quality FL-3, FL-20 to
//! FL-22) --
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
//! **The workspace switch** (rule R20.3's "workspace switch", roadmap
//! M22.7): Ctrl and Alt held, Right pressed slides the desktop to the
//! workspace on the right over the desktop's one duration, on its move
//! curve; Right let go and Ctrl+Alt+Left slide it back, the desktop left
//! on the workspace it was found on. The desktop slides to a workspace
//! there is: the last, empty one beside the windows' (GNOME's dynamic
//! workspaces); a desktop with no window at all has no other, and nothing
//! slides, which shows as a failed scene.
//!
//! **The workspace swipe** (R20.3's "touchpad swipes", M22.7): a touchpad
//! of up to four fingers made and taken beside the keyboard; three fingers
//! put down a centimetre apart and moved left together [`SWIPE_STEPS`]
//! times [`SWIPE_STEP`] units -- fast enough to fling the desktop on, far
//! too little to bring the next workspace whole --, held still
//! [`SWIPE_STILL`]; the trigger, and the fingers lifted: the desktop goes
//! on to the workspace on the right at the speed it was let go at, which
//! is slower than the one duration's start from where it is, so the slide
//! after the fingers takes the one duration (`atomos_motion::handed_us`).
//! Ctrl+Alt+Left slides the desktop back. Two animations of each run are
//! judged (the coordinator's ruling on workspacesfull's second review,
//! decision 2):
//!
//! - **under the fingers**, the desktop held 1:1 where they are: the first
//!   [`UNTIMED_STEPS`] steps a [`SWIPE_FRAME`] apart -- the first is the
//!   swipe's deciding, which moves nothing; the second moves the desktop,
//!   whose frame wakes the display's blanks --, then [`WAKE`]; every
//!   later step timed by the display's own blanks as `files-resize` times
//!   its steps ([`super::resize::step_times`]): a quarter of a refresh
//!   after a blank of those recorded so far, a refresh apart, the
//!   panel's period as its blanks keep it, or [`REFRESH_NS`] where they
//!   are too few to measure it. Each is marked an input's motion, the
//!   first of them also the trigger [`TRACKED`]; they are judged as
//!   `files-resize`'s steps are, from the first over a refresh a step,
//!   each shown by the next refresh and none dropped, a step sent off its
//!   phase making the run invalid. A refresh apart the fingers go 13 of
//!   libinput's units in 16.7 ms at 60 Hz, 0.78 a millisecond, above the
//!   fling's 0.6; on a panel slower than [`FLUNG_PERIOD_NS`] they would
//!   not fling, and no step is timed: the run is invalid;
//! - **the slide after the lift**, from its own trigger, as `overview` is.
//!
//! One recording holds both; each is judged on it with the other's
//! trigger taken out.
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
use atomos_frametrace::marker::{Input, Marker};
use atomos_frametrace::run::{self, Run};
use atomos_frametrace::trace::{self, Kind, Trace};
use atomos_session_driver::input::{fingers_down, fingers_moved, fingers_up};
use atomos_syscall::uinput::{
    Event, KEY_LEFT, KEY_LEFT_ALT, KEY_LEFT_CTRL, KEY_LEFT_META, KEY_RIGHT, KEY_TAB,
};

use super::resize;
use crate::command::Settings;
use crate::injection::{self, Blanks, Device, Hardware, Pointing, Timing, Touching, Typing};
use crate::machine::Machine;
use crate::pace::Wall;
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// The requirements the claims trace to.
pub const REQUIREMENTS: [&str; 11] = [
    "R22.53", "R20.3", "FL-3", "FL-20", "FL-21", "FL-22", "D-36", "M22.33", "M22.7", "0225", "0263",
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

/// How far the swipe's fingers move a step, leftwards, in the touchpad's
/// units: 4, a third of a millimetre at its 12 a millimetre -- 13 of
/// libinput's unaccelerated units, a thirtieth of a workspace.
pub const SWIPE_STEP: i32 = 4;

/// How many steps the swipe's fingers move: a third of a workspace, the
/// first two taking its way (`desktop/swipe.rs`'s 16 units).
pub const SWIPE_STEPS: i32 = 10;

/// The time after the swipe's fingers are put down and after each of its
/// untimed steps, as the `gestures` claim plays a touchpad.
pub const SWIPE_FRAME: Duration = Duration::from_millis(10);

/// The swipe's steps sent before the display's blanks time the rest: the
/// deciding one, which moves nothing (`desktop/swipe.rs`'s 16 units), and
/// the first that moves the desktop, whose frame wakes the blanks.
pub const UNTIMED_STEPS: i32 = 2;

/// The wait after the untimed steps for their frame and its blanks to be
/// recorded: two refreshes at 60 Hz.
pub const WAKE: Duration = Duration::from_millis(34);

/// The refresh's period the swipe's steps are timed by where the blanks
/// recorded are too few to measure the panel's: the laptop's 60 Hz
/// (FL-3), in nanoseconds.
pub const REFRESH_NS: i64 = 16_666_667;

/// The longest refresh period the swipe's steps are timed at, a step a
/// refresh: 13 of libinput's units each 20 ms, 0.65 a millisecond, a
/// margin above the fling's 0.6 (`desktop/swipe.rs`'s `FLING_SPEED`).
/// Slower, the fingers would let go below it, the desktop slide back --
/// judged as the slide to the right -- and the Ctrl+Alt+Left after it
/// take the person's session to a workspace the run never left
/// (REQ-TEST-903): no step is timed, and the run is invalid.
pub const FLUNG_PERIOD_NS: i64 = 20_000_000;

/// The trigger of the frames under the swipe's fingers.
pub const TRACKED: &str = "workspace-swipe-fingers";

/// How long the swipe's fingers are held still before they are lifted:
/// three refreshes at 60 Hz, so that no frame of theirs is the slide's,
/// and within the 150 ms whose steps the speed let go at is read over.
pub const SWIPE_STILL: Duration = Duration::from_millis(50);

/// How long fingers a failed run leaves on the touchpad are held still
/// before they are lifted: longer than the 150 ms whose steps the speed
/// let go at is read over (`desktop/swipe.rs`'s `HISTORY_US`), so that
/// they let go at no speed and the desktop, a third of the way across at
/// most, goes back to the workspace it was found on.
pub const LIFT_STILL: Duration = Duration::from_millis(200);

/// Where the swipe's three fingers are put down, a centimetre apart in
/// the touchpad's middle.
const SWIPE_FINGERS: [(i32, i32); 3] = [(480, 400), (600, 400), (720, 400)];

/// What a run does to the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Act {
    /// A key pressed, or let go.
    Key(u16, bool),
    /// A frame of the touchpad's fingers, then [`SWIPE_FRAME`].
    Touch(Vec<Event>),
    /// The fingers held still, or the keys held, this long.
    Still(Duration),
}

/// `strokes` as acts: each key pressed or let go.
fn keys(strokes: &[(u16, bool)]) -> Vec<Act> {
    strokes
        .iter()
        .map(|&(code, down)| Act::Key(code, down))
        .collect()
}

/// The swipe's fingers after `step` steps left: their frame.
fn swiped(step: i32) -> Vec<Event> {
    let places: Vec<(i32, i32)> = SWIPE_FINGERS
        .iter()
        .map(|&(x, y)| (x - SWIPE_STEP * step, y))
        .collect();
    fingers_moved(&places)
}

/// The swipe's fingers put down and moved its [`UNTIMED_STEPS`]: each
/// frame.
fn swipe() -> Vec<Act> {
    let mut acts = vec![Act::Touch(fingers_down(1, &SWIPE_FINGERS))];
    acts.extend((1..=UNTIMED_STEPS).map(|step| Act::Touch(swiped(step))));
    acts
}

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
    /// How long its desktop takes to slide to the workspace beside, from
    /// its first frame: by a key, and on from where fingers let it go
    /// slower than the slide's own start.
    pub slide: Duration,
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
    slide: ONE_DURATION,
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

atomos_error::error! {
    /// Why a machine's animations are not judged.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
}

/// The desktops the claims know, each with its compositor's program.
fn known() -> String {
    DESKTOPS
        .iter()
        .map(|desktop| format!("{}, {}", desktop.name, desktop.compositor))
        .collect::<Vec<_>>()
        .join("; ")
}

/// A shell animation a key or fingers start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Animation {
    /// The activities overview opened by Super.
    Overview,
    /// The overview opened by Super with the pointer moving through its
    /// passage.
    OverviewPointer,
    /// The window switcher's popup faded out by Alt's release.
    WindowSwitcher,
    /// The desktop slid to the workspace on the right by Ctrl+Alt+Right.
    WorkspaceSwitch,
    /// The desktop going on to the workspace on the right as three
    /// fingers that swiped across are lifted.
    WorkspaceSwipe,
}

impl Animation {
    /// The claim's word, which is also its trigger's name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::OverviewPointer => "overview-pointer",
            Self::WindowSwitcher => "window-switcher",
            Self::WorkspaceSwitch => "workspace-switch",
            Self::WorkspaceSwipe => "workspace-swipe",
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
            Self::WorkspaceSwitch | Self::WorkspaceSwipe => desktop.slide,
        }
    }

    /// Whether its runs play a touchpad beside the keyboard.
    #[must_use]
    pub const fn touches(self) -> bool {
        matches!(self, Self::WorkspaceSwipe)
    }

    /// What leads up to the trigger.
    fn opening(self) -> Vec<Act> {
        match self {
            Self::Overview | Self::OverviewPointer => keys(&[(KEY_LEFT_META, true)]),
            Self::WindowSwitcher => {
                keys(&[(KEY_LEFT_ALT, true), (KEY_TAB, true), (KEY_TAB, false)])
            }
            Self::WorkspaceSwitch => keys(&[(KEY_LEFT_CTRL, true), (KEY_LEFT_ALT, true)]),
            Self::WorkspaceSwipe => swipe(),
        }
    }

    /// The frames that follow the opening, each timed by the display's
    /// blanks: the swipe's steps after its untimed ones.
    fn paced(self) -> Vec<Vec<Event>> {
        match self {
            Self::WorkspaceSwipe => (UNTIMED_STEPS + 1..=SWIPE_STEPS).map(swiped).collect(),
            Self::Overview
            | Self::OverviewPointer
            | Self::WindowSwitcher
            | Self::WorkspaceSwitch => Vec::new(),
        }
    }

    /// The wait after it, for what it shows to settle.
    const fn settling(self) -> Duration {
        match self {
            Self::Overview | Self::OverviewPointer | Self::WorkspaceSwitch => Duration::ZERO,
            Self::WindowSwitcher => SHOWING,
            Self::WorkspaceSwipe => SWIPE_STILL,
        }
    }

    /// What starts the animation, at once after its trigger.
    fn starting(self) -> Vec<Act> {
        match self {
            Self::Overview | Self::OverviewPointer => keys(&[(KEY_LEFT_META, false)]),
            Self::WindowSwitcher => keys(&[(KEY_LEFT_ALT, false)]),
            Self::WorkspaceSwitch => keys(&[(KEY_RIGHT, true)]),
            Self::WorkspaceSwipe => vec![Act::Touch(fingers_up(SWIPE_FINGERS.len()))],
        }
    }

    /// What closes what a run opened: the overview left, the window that
    /// was in front chosen back, the workspace it was found on shown again.
    fn closing(self) -> Vec<Act> {
        match self {
            Self::Overview | Self::OverviewPointer => {
                keys(&[(KEY_LEFT_META, true), (KEY_LEFT_META, false)])
            }
            Self::WindowSwitcher => keys(&[
                (KEY_LEFT_ALT, true),
                (KEY_TAB, true),
                (KEY_TAB, false),
                (KEY_LEFT_ALT, false),
            ]),
            Self::WorkspaceSwitch => keys(&[
                (KEY_RIGHT, false),
                (KEY_LEFT, true),
                (KEY_LEFT, false),
                (KEY_LEFT_ALT, false),
                (KEY_LEFT_CTRL, false),
            ]),
            Self::WorkspaceSwipe => keys(&[
                (KEY_LEFT_CTRL, true),
                (KEY_LEFT_ALT, true),
                (KEY_LEFT, true),
                (KEY_LEFT, false),
                (KEY_LEFT_ALT, false),
                (KEY_LEFT_CTRL, false),
            ]),
        }
    }

    /// What lets go what a run left held after `opened` of its opening
    /// acts were done and its starting one was not: the keys held, or the
    /// fingers on the touchpad, held still [`LIFT_STILL`] first, so that
    /// they let go at no speed and fling the desktop nowhere.
    fn finishing(self, opened: usize) -> Vec<Act> {
        match (self, opened) {
            (_, 0) => Vec::new(),
            (Self::WorkspaceSwipe, _) => {
                let mut acts = vec![Act::Still(LIFT_STILL)];
                acts.extend(self.starting());
                acts
            }
            (Self::Overview | Self::OverviewPointer, _) | (Self::WindowSwitcher, 1 | 3..) => {
                self.starting()
            }
            (Self::WindowSwitcher, 2) => keys(&[(KEY_TAB, false), (KEY_LEFT_ALT, false)]),
            (Self::WorkspaceSwitch, 1) => keys(&[(KEY_LEFT_CTRL, false)]),
            (Self::WorkspaceSwitch, _) => keys(&[(KEY_LEFT_ALT, false), (KEY_LEFT_CTRL, false)]),
        }
    }

    /// Whether what lets go of what `opened` opening acts held opens
    /// something the closing acts must close: the overview, once Super was
    /// pressed; a switch, once Tab was. No workspace is switched to before
    /// Right is pressed, nor by fingers held still before they are lifted
    /// ([`Self::finishing`]).
    const fn toggled(self, opened: usize) -> bool {
        match self {
            Self::Overview | Self::OverviewPointer => opened >= 1,
            Self::WindowSwitcher => opened >= 2,
            Self::WorkspaceSwitch | Self::WorkspaceSwipe => false,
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
            Self::WorkspaceSwitch => (
                "Ctrl+Alt+Right slides the desktop to the workspace on the right",
                desktop.slide,
                "",
            ),
            Self::WorkspaceSwipe => (
                "three fingers lifted after a swipe across, the desktop goes on to the workspace on the right",
                desktop.slide,
                "; and the frames under the fingers before, the desktop held where they are, each step a refresh apart and shown by the next refresh",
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

atomos_error::error! {
    /// Why a run was not driven to its end.
    #[derive(Debug)]
    enum Unrun {
        /// A device, the recorder or the clock refused.
        #[error(transparent)]
        Driven(#[from] injection::Error),
        /// The display's refresh is too slow for a step a refresh to fling
        /// the desktop on.
        #[error(
            "the display's refresh, {period_ns} ns by its blanks, is longer than the {} ns at which a step of the swipe's a refresh still flings the desktop on: no step was timed, and the fingers were lifted still",
            FLUNG_PERIOD_NS
        )]
        Slow {
            /// The period its blanks kept.
            period_ns: i64,
        },
    }
}

atomos_error::error! {
    /// Why the runs were not driven to their end.
    #[derive(Debug)]
    enum Undriven {
        /// A run was not driven or its recording not read.
        #[error("run {index} was not driven and recorded")]
        Run {
            /// The run's number, from 1.
            index: u32,
            /// Why.
            #[source]
            source: Unrun,
        },
        /// The virtual keyboard, or the pointer, stayed.
        #[error("the virtual devices were not taken away")]
        Kept(#[source] injection::Error),
    }
}

/// The claim asked of the machine: of the desktop it runs, and of none
/// the claims do not know.
#[must_use]
pub fn run(animation: Animation, machine: &Machine, settings: &Settings) -> Record {
    let desktop = match desktop(machine) {
        Ok(desktop) => desktop,
        Err(error) => return refused(animation, &error),
    };
    let mut drive = Hardware::new(machine, machine.uinput(), Wall);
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
pub(super) fn nanoseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

/// The claim for `animation` on `desktop` measured through `drive`:
/// `runs` runs.
pub fn measured(
    animation: Animation,
    desktop: &Desktop,
    runs: u32,
    drive: &mut (impl Typing + Touching + Timing + Pointing),
) -> Record {
    let failed = |verdict, why: String| record(animation, verdict, Vec::new(), vec![why]);
    let unattached = |error: &injection::Error, what: &str| {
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
    let mut node = match drive.attach_keyboard() {
        Ok(node) => node,
        Err(error) => return unattached(&error, "keyboard"),
    };
    if animation.touches() {
        match drive.attach_touchpad() {
            Ok(pad) => node = format!("{node} and the touchpad as {pad}"),
            Err(error) => {
                // The keyboard taken away with it; what failed first is said.
                let _detached = drive.detach();
                return unattached(&error, "touchpad");
            }
        }
    }
    if animation.moves_pointer()
        && let Err(error) = drive.attach(Device::Pointer)
    {
        // The keyboard is taken away with it; what that answered is said
        // after the pointer's refusal, which decides the verdict.
        let mut refused = unattached(&error, "pointer");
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
    drive: &mut (impl Typing + Touching + Timing + Pointing),
) -> Result<Vec<String>, Undriven> {
    let mut texts = Vec::new();
    for index in 1..=runs {
        let text =
            ran(animation, desktop, drive).map_err(|source| Undriven::Run { index, source })?;
        texts.push(text);
    }
    Ok(texts)
}

/// `acts` done in order, up to the first refused: how many were, and the
/// refusal. A frame of the touchpad's is followed by [`SWIPE_FRAME`].
fn acted(
    drive: &mut (impl Typing + Touching),
    acts: &[Act],
) -> (usize, Result<(), injection::Error>) {
    for (index, act) in acts.iter().enumerate() {
        let done = match act {
            Act::Key(code, down) => drive.press(*code, *down),
            Act::Touch(events) => drive.touch(events).map(|()| drive.pause(SWIPE_FRAME)),
            Act::Still(duration) => {
                drive.pause(*duration);
                Ok(())
            }
        };
        if let Err(error) = done {
            return (index, Err(error));
        }
    }
    (acts.len(), Ok(()))
}

/// `frames` of the touchpad's sent in order, each a quarter of a refresh
/// after a blank, a refresh apart, timed by the blanks recorded so far
/// ([`super::resize::step_times`]); each marked an input's motion, the
/// first also the trigger [`TRACKED`]. Up to the first refused: how many
/// were sent, and the refusal; none, where the refresh is longer than
/// [`FLUNG_PERIOD_NS`].
fn paced(
    drive: &mut (impl Touching + Timing),
    frames: &[Vec<Event>],
) -> (usize, Result<(), Unrun>) {
    let laid = drive.so_far().and_then(|so_far| {
        let now = drive.monotonic_ns()?;
        // A trace that does not read, or holds no blank yet, times the
        // steps from now: their phases then judge the run.
        let read = trace::read(&so_far).ok();
        let blank = read.as_ref().and_then(resize::latest_blank).unwrap_or(now);
        let period = read
            .as_ref()
            .and_then(resize::blank_period)
            .unwrap_or(REFRESH_NS);
        Ok((period, resize::step_times(blank, period, now, frames.len())))
    });
    let times = match laid {
        Ok((period_ns, _)) if period_ns > FLUNG_PERIOD_NS => {
            return (0, Err(Unrun::Slow { period_ns }));
        }
        Ok((_, times)) => times,
        Err(error) => return (0, Err(error.into())),
    };
    for (index, (events, &at)) in frames.iter().zip(&times).enumerate() {
        let sent = drive
            .wait_until(at)
            .and_then(|()| {
                if index == 0 {
                    drive.mark(&Marker::Trigger(TRACKED.to_owned()))
                } else {
                    Ok(())
                }
            })
            .and_then(|()| drive.mark(&Marker::Input(Input::Motion)))
            .and_then(|()| drive.touch(events));
        if let Err(error) = sent {
            return (index, Err(error.into()));
        }
    }
    (frames.len(), Ok(()))
}

/// One run of `animation`: its trace. The recording is stopped and taken
/// away, and what the run opened closed, whatever failed.
fn ran(
    animation: Animation,
    desktop: &Desktop,
    drive: &mut (impl Typing + Touching + Timing + Pointing),
) -> Result<String, Unrun> {
    drive.record(Blanks::Every)?;
    let (mut opened, opening) = acted(drive, &animation.opening());
    let mut opening = opening.map_err(Unrun::from);
    let frames = animation.paced();
    if opening.is_ok() && !frames.is_empty() {
        drive.pause(WAKE);
        let (sent, pacing) = paced(drive, &frames);
        opened += sent;
        opening = pacing;
    }
    let started = opening
        .and_then(|()| {
            drive.pause(animation.settling());
            drive
                .mark(&Marker::Trigger(animation.word().to_owned()))
                .map_err(Unrun::from)
        })
        .and_then(|()| acted(drive, &animation.starting()).1.map_err(Unrun::from));
    let keyed = started.is_ok();
    let passed = started.and_then(|()| passage(animation, desktop, drive).map_err(Unrun::from));
    let trace = drive.recorded();
    let mut closing = Vec::new();
    if !keyed {
        closing.extend(animation.finishing(opened));
    }
    if keyed || animation.toggled(opened) {
        closing.extend(animation.closing());
    }
    let (_, closed) = acted(drive, &closing);
    drive.pause(REST);
    let text = passed.and(trace.map_err(Unrun::from))?;
    closed.map(|()| text).map_err(Unrun::from)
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

/// The runs' traces, `texts`, judged one by one and together: the
/// animation, and the frames under the swipe's fingers where it has them.
fn judged(animation: Animation, desktop: &Desktop, node: &str, texts: &[String]) -> Record {
    let settings = run::Settings {
        start: desktop.start,
        ..run::Settings::lasting(nanoseconds(animation.duration(desktop)))
    };
    let tracks = !animation.paced().is_empty();
    let steps = animation.paced().len();
    let mut runs = Vec::new();
    let mut tracked = Vec::new();
    let mut periods = Vec::new();
    for (index, text) in (1..).zip(texts) {
        match trace::read(text) {
            Ok(read) => {
                if !tracks {
                    runs.push(run::judged(&read, &settings));
                    continue;
                }
                // One recording holds both: each judged with the other's
                // trigger taken out, the frames under the fingers by the
                // recording's own blanks' period, as their steps were timed.
                runs.push(run::judged(&only(&read, animation.word()), &settings));
                let period = resize::blank_period(&read).unwrap_or(REFRESH_NS);
                periods.push(period);
                let fingers = run::Settings::lasting(resize::duration_ns(steps, period));
                tracked.push(resize::timed(
                    run::judged(&only(&read, TRACKED), &fingers),
                    &read,
                    period,
                ));
            }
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
    let mut verdicts = vec![verdict(&judgement)];
    let mut measured = measures(animation.duration(desktop), &judgement);
    if tracks {
        let fingers = batch::judged(&tracked, Policy::Gated, None);
        evidence.extend(
            (1..)
                .zip(&tracked)
                .map(|(index, run)| format!("under the fingers, {}", said(index, run))),
        );
        evidence.extend(
            fingers
                .findings
                .iter()
                .map(|finding| format!("under the fingers: {finding}")),
        );
        // Each step shown by the next refresh, as `files-resize`'s are: the
        // first's frame within a refresh, and none dropped after it.
        let next = resize::shown_by_the_next_refresh(&fingers);
        if !next {
            evidence.push(format!(
                "under the fingers: the first timed step's frame was not shown by the next refresh: p95 {} us after the step",
                fingers.first_frame_p95_ns.unwrap_or(0) / 1_000
            ));
        }
        verdicts.push(match verdict(&fingers) {
            Verdict::Held if !next => Verdict::Failed,
            other => other,
        });
        // Said as `files-resize`'s are: the first frame's budget a refresh,
        // as it is judged, and the steps' period the one the runs were
        // judged by -- the batch's refresh, or the first run's.
        let period = fingers
            .refresh_ns
            .or_else(|| periods.first().copied())
            .unwrap_or(REFRESH_NS);
        measured.extend(
            resize::measures(steps, period, &fingers)
                .into_iter()
                .map(|measure| Measure {
                    name: format!("fingers-{}", measure.name),
                    ..measure
                }),
        );
    }
    // Failed where either failed; else invalid where either was; else held.
    let verdict = [Verdict::Failed, Verdict::Invalid]
        .into_iter()
        .find(|worse| verdicts.contains(worse))
        .unwrap_or(Verdict::Held);
    record(animation, verdict, measured, evidence)
}

/// The verdict of a batch `judgement`.
fn verdict(judgement: &Judgement) -> Verdict {
    if judgement.passed() {
        Verdict::Held
    } else if judgement.is_infrastructure_failure() {
        Verdict::Invalid
    } else {
        Verdict::Failed
    }
}

/// `trace` with every trigger but `kept` taken out: one recording's
/// animation judged on its own.
fn only(trace: &Trace, kept: &str) -> Trace {
    let mut only = trace.clone();
    only.events.retain(
        |event| !matches!(&event.kind, Kind::Marker(Marker::Trigger(name)) if name != kept),
    );
    only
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
    use atomos_syscall::uinput::{
        Event, KEY_LEFT, KEY_LEFT_ALT, KEY_LEFT_CTRL, KEY_LEFT_META, KEY_RIGHT, KEY_TAB,
    };

    use super::{
        ATOMOS, Animation, Error, MOVING_REQUIREMENTS, REFRESH_NS, REQUIREMENTS, RUNS, SWIPE_STEPS,
        UNTIMED_STEPS, desktop, measured, run,
    };
    use crate::claims::resize::{LEAD_NS, step_times};
    use crate::command::Settings;
    use crate::injection::{
        self, Blanks, Device, Drive, Pointing, Recording, Timing, Touching, Typing,
    };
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
        refuse_touchpad: bool,
        /// The trace recorded so far, where it reads; none where reading
        /// it is refused.
        so_far: Option<String>,
        presses: usize,
        asked: Vec<String>,
        clock: i64,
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
                refuse_touchpad: false,
                so_far: Some(woken()),
                presses: 0,
                asked: Vec::new(),
                clock: WOKEN_NS,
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

    impl Touching for Keyed {
        fn attach_touchpad(&mut self) -> Result<String, injection::Error> {
            self.asked.push("attach touchpad".to_owned());
            if self.refuse_touchpad {
                return Err(injection::Error::Unread {
                    node: "/dev/input/event23".to_owned(),
                    bound: injection::ATTACHING,
                });
            }
            Ok("/dev/input/event23".to_owned())
        }

        /// A frame counts as a press does: the `refused`th of either is
        /// refused.
        fn touch(&mut self, events: &[Event]) -> Result<(), injection::Error> {
            self.presses += 1;
            self.asked.push(format!("touch {}", events.len()));
            if self.refused == Some(self.presses) {
                return Err(injection::Error::Detached);
            }
            Ok(())
        }
    }

    impl Timing for Keyed {
        fn so_far(&mut self) -> Result<String, injection::Error> {
            self.asked.push("so far".to_owned());
            self.so_far.clone().ok_or(injection::Error::Detached)
        }

        fn monotonic_ns(&mut self) -> Result<i64, injection::Error> {
            Ok(self.clock)
        }

        fn wait_until(&mut self, at_ns: i64) -> Result<(), injection::Error> {
            self.asked.push(format!("until {at_ns}"));
            self.clock = self.clock.max(at_ns);
            Ok(())
        }
    }

    /// The blanks recorded by the time the swipe's untimed steps were
    /// shown: two, too few to measure the panel's period by.
    fn woken() -> String {
        let mut scene = Scene::new();
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        scene.blank(0, 50).blank(1, 50);
        scene.text()
    }

    /// The blanks recorded by then on a panel of 40 Hz: ten, 25 ms apart,
    /// enough to measure its period by.
    fn slow() -> String {
        let mut scene = Scene::new();
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..10 {
            scene.blank_shifted(index, i64::from(index) * (25_000 - 16_667));
        }
        scene.text()
    }

    /// The monotonic clock as the swipe's paced steps are timed: 3 ms past
    /// [`woken`]'s latest blank.
    const WOKEN_NS: i64 = (80_000_000 + 16_667 + 3_000) * 1_000;

    /// The swipe's steps timed by the blanks.
    fn paced() -> usize {
        usize::try_from(SWIPE_STEPS - UNTIMED_STEPS).expect("a count")
    }

    /// A swipe's trace: the steps under the fingers a quarter of a refresh
    /// plus `phase_us` after their blanks from the third, the first the
    /// fingers' trigger, each one's frame at the blank `late` after the
    /// next where `fingers` says; then, three blanks on, the slide's
    /// trigger and a frame at each of its blanks `slide` says.
    fn swiped(fingers: &[bool], late: u32, phase_us: i64, slide: &[bool]) -> String {
        let mut scene = Scene::new();
        let steps = u32::try_from(fingers.len()).expect("few");
        let lift = 2 + steps + 3;
        let blanks = lift + 1 + u32::try_from(slide.len()).expect("few") + 13;
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..blanks {
            scene.blank(index, 50);
        }
        for (step, shown) in (0..steps).zip(fingers) {
            let at = Scene::blank_us(2 + step) + 16_667 / 4 + phase_us;
            if step == 0 {
                scene.mark(at, "frametrace trigger workspace-swipe-fingers");
            }
            scene.mark(at + 1, "frametrace input motion");
            if *shown {
                let blank = 3 + step + late;
                scene.frame(Scene::blank_us(blank) - 4_000);
                scene.flip(blank, 60);
            }
        }
        scene.mark(
            Scene::blank_us(lift) + 100,
            "frametrace trigger workspace-swipe",
        );
        for (index, shown) in (lift + 1..).zip(slide) {
            if *shown {
                scene.frame(Scene::blank_us(index) - 4_000);
                scene.flip(index, 60);
            }
        }
        scene.mark(Scene::blank_us(blanks), "frametrace stop");
        scene.text()
    }

    /// A swipe shown at every refresh, under the fingers and after.
    fn smooth() -> String {
        swiped(&vec![true; paced()], 0, 0, &[true; 12])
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
            Animation::WorkspaceSwitch,
            Animation::WorkspaceSwipe,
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

    /// Verifies: REQ-TEST-902, REQ-TEST-903, R20.3, M22.7. Technique:
    /// partition, fault-injection. Oracle: specification (decision 0263,
    /// amended 2026-12-31).
    ///
    /// Positive: the workspace switch's run -- Ctrl and Alt held, the
    /// trigger, Right pressed; the recording past the slide's one
    /// duration; Right let go and Ctrl+Alt+Left back, then Alt and Ctrl
    /// let go -- holds where the slide drew at every refresh.
    #[test]
    fn a_workspace_switch_slides_right_and_is_taken_back_by_ctrl_alt_left() {
        let mut keyed = Keyed::new(vec![trace(&[true; 12])]);
        let record = measured(Animation::WorkspaceSwitch, &ATOMOS, 1, &mut keyed);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "workspace-switch");
        assert_eq!(measure(&record, "duration"), Some(200_000_000));
        assert_eq!(measure(&record, "dropped"), Some(0));
        let (ctrl, alt) = (stroke(KEY_LEFT_CTRL), stroke(KEY_LEFT_ALT));
        let (right, left) = (stroke(KEY_RIGHT), stroke(KEY_LEFT));
        assert_eq!(
            keyed.asked,
            [
                "attach",
                "record Every",
                &ctrl[0],
                &alt[0],
                "pause 0",
                "mark Trigger(\"workspace-switch\")",
                &right[0],
                "pause 300000",
                "recorded",
                &right[1],
                &left[0],
                &left[1],
                &alt[1],
                &ctrl[1],
                "pause 1000000",
                "detach",
            ]
        );
        assert!(
            record.evidence[0].ends_with(
                "Ctrl+Alt+Right slides the desktop to the workspace on the right in 200 ms from its first frame, the desktop's one duration (atomos_motion, decision 0257)"
            ),
            "{record:?}"
        );
        // Right's press refused: Alt and Ctrl let go, and no workspace was
        // switched to, so none is switched back.
        let mut refused = Keyed::new(vec![trace(&[true; 12])]);
        refused.refused = Some(3);
        let record = measured(Animation::WorkspaceSwitch, &ATOMOS, 1, &mut refused);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            refused.asked[5..],
            [
                "mark Trigger(\"workspace-switch\")",
                &right[0],
                "recorded",
                &alt[1],
                &ctrl[1],
                "pause 1000000",
                "detach",
            ]
        );
        // Alt's press refused: Ctrl alone is let go.
        let mut ctrl_alone = Keyed::new(vec![trace(&[true; 12])]);
        ctrl_alone.refused = Some(2);
        let record = measured(Animation::WorkspaceSwitch, &ATOMOS, 1, &mut ctrl_alone);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            ctrl_alone.asked[2..],
            [
                &ctrl[0],
                &alt[0],
                "recorded",
                &ctrl[1],
                "pause 1000000",
                "detach"
            ]
        );
    }

    /// The touchpad's frames of the swipe's run up to its paced steps:
    /// three fingers down, the untimed steps, the wait for the blanks.
    fn untimed() -> Vec<String> {
        let mut asked = vec!["touch 16".to_owned(), "pause 10000".to_owned()];
        for _ in 0..UNTIMED_STEPS {
            asked.extend(["touch 11".to_owned(), "pause 10000".to_owned()]);
        }
        asked.extend(["pause 34000".to_owned(), "so far".to_owned()]);
        asked
    }

    /// Verifies: REQ-TEST-902, R20.3, M22.7. Technique: partition.
    /// Oracle: specification (decision 0263, amended 2026-12-31; the
    /// coordinator's ruling on workspacesfull's second review, decision 2).
    ///
    /// The workspace swipe's run: the touchpad taken beside the keyboard,
    /// three fingers down, the untimed steps, then each step a quarter of a
    /// refresh after a blank, a refresh apart, marked, the first the
    /// fingers' trigger; held still, the slide's trigger, the fingers
    /// lifted; Ctrl+Alt+Left back. Both the frames under the fingers and
    /// the slide are judged, and a blank without a frame in either fails
    /// it.
    #[test]
    fn a_workspace_swipe_is_judged_under_the_fingers_and_by_the_slide_after_their_lift() {
        let mut keyed = Keyed::new(vec![smooth()]);
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut keyed);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "workspace-swipe");
        assert_eq!(measure(&record, "duration"), Some(200_000_000));
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(measure(&record, "fingers-valid-runs"), Some(1));
        assert_eq!(measure(&record, "fingers-frames"), Some(8));
        assert_eq!(measure(&record, "fingers-dropped"), Some(0));
        // Said as judged: the first frame held to a refresh, the steps a
        // refresh of the recording's own blanks apart.
        assert_eq!(
            measure(&record, "fingers-first-frame-budget"),
            Some(16_667_000)
        );
        assert_eq!(measure(&record, "fingers-step-period"), Some(16_667_000));
        assert_eq!(measure(&record, "fingers-steps"), Some(8));
        let mut expected: Vec<String> = ["attach", "attach touchpad", "record Every"]
            .map(str::to_owned)
            .to_vec();
        expected.extend(untimed());
        // The steps a refresh apart, a quarter of one after a blank: the
        // blanks too few to measure, the period the panel's 60 Hz.
        let blank = (80_000_000 + 16_667) * 1_000;
        let times = step_times(blank, REFRESH_NS, WOKEN_NS, paced());
        assert_eq!(times[0], blank + REFRESH_NS + REFRESH_NS / 4);
        assert!(times[0] >= WOKEN_NS + LEAD_NS);
        assert_eq!(times[1] - times[0], REFRESH_NS);
        for (index, at) in times.iter().enumerate() {
            expected.push(format!("until {at}"));
            if index == 0 {
                expected.push("mark Trigger(\"workspace-swipe-fingers\")".to_owned());
            }
            expected.extend(["mark Input(Motion)".to_owned(), "touch 11".to_owned()]);
        }
        expected.extend(
            [
                "pause 50000",
                "mark Trigger(\"workspace-swipe\")",
                "touch 8",
                "pause 10000",
                "pause 300000",
                "recorded",
            ]
            .map(str::to_owned),
        );
        let (ctrl, alt, left) = (
            stroke(KEY_LEFT_CTRL),
            stroke(KEY_LEFT_ALT),
            stroke(KEY_LEFT),
        );
        expected.extend([
            ctrl[0].clone(),
            alt[0].clone(),
            left[0].clone(),
            left[1].clone(),
            alt[1].clone(),
            ctrl[1].clone(),
        ]);
        expected.extend(["pause 1000000".to_owned(), "detach".to_owned()]);
        assert_eq!(keyed.asked, expected);
        assert!(
            record.evidence[0].starts_with(
                "the virtual keyboard was taken by the compositor as /dev/input/event22 and the touchpad as /dev/input/event23; "
            ),
            "{record:?}"
        );
        assert!(
            record.evidence[0].ends_with(
                "and the frames under the fingers before, the desktop held where they are, each step a refresh apart and shown by the next refresh"
            ),
            "{record:?}"
        );
        assert!(
            record.evidence.iter().any(|line| line
                .starts_with("under the fingers, run 1: 8 new frames over 8 blanks, 0 dropped")),
            "{record:?}"
        );
        // A blank of the slide without a frame.
        let mut frames = [true; 12];
        frames[4] = false;
        let mut dropped = Keyed::new(vec![swiped(&vec![true; paced()], 0, 0, &frames)]);
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut dropped);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(1));
        assert_eq!(measure(&record, "fingers-dropped"), Some(0));
    }

    /// Verifies: R20.3, M22.7. Technique: partition. Oracle:
    /// specification (the coordinator's ruling on workspacesfull's second
    /// review, decision 2).
    ///
    /// Under the fingers: a step whose frame never came fails the claim,
    /// the slide whole; so do steps each shown a refresh late; a step sent
    /// off its phase says nothing of the compositor, and the run does not
    /// count.
    #[test]
    fn frames_under_the_fingers_dropped_late_or_off_phase_do_not_hold() {
        let mut fingers = vec![true; paced()];
        fingers[3] = false;
        let mut dropped = Keyed::new(vec![swiped(&fingers, 0, 0, &[true; 12])]);
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut dropped);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(measure(&record, "fingers-dropped"), Some(1));
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("under the fingers: ")),
            "{record:?}"
        );
        let mut late = Keyed::new(vec![swiped(&vec![true; paced()], 1, 0, &[true; 12])]);
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut late);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            record.evidence.iter().any(|line| line.starts_with(
                "under the fingers: the first timed step's frame was not shown by the next refresh"
            )),
            "{record:?}"
        );
        // A recording without a blank: no refresh to say, and the steps'
        // period the one the run was judged by, the panel's 60 Hz.
        let mut blind = Scene::new();
        blind.mark(Scene::blank_us(0) - 500, "frametrace start");
        blind.mark(
            Scene::blank_us(2),
            "frametrace trigger workspace-swipe-fingers",
        );
        blind.mark(Scene::blank_us(12), "frametrace trigger workspace-swipe");
        blind.mark(Scene::blank_us(30), "frametrace stop");
        let mut unseen = Keyed::new(vec![blind.text()]);
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut unseen);
        assert_ne!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(measure(&record, "fingers-step-period"), Some(REFRESH_NS));
        assert_eq!(measure(&record, "fingers-first-frame-budget"), None);
        let mut off = Keyed::new(vec![swiped(&vec![true; paced()], 0, 5_000, &[true; 12])]);
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut off);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(measure(&record, "fingers-valid-runs"), Some(0));
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line
                    .starts_with("under the fingers, run 1 does not count: input 1 came")),
            "{record:?}"
        );
    }

    /// Verifies: REQ-TEST-903, M22.7. Technique: fault-injection. Oracle:
    /// specification (workspacesfull's second review, finding 1).
    ///
    /// No touchpad the compositor takes: the claim is unmet, the keyboard
    /// taken away, nothing done. A frame refused half-way -- among the
    /// untimed steps, or among the timed ones, when two or more steps are
    /// in the tracker's history and would fling the desktop on: the fingers
    /// held still longer than that history first, so that they let go at
    /// no speed and the desktop goes back, then lifted; no workspace is
    /// switched back; the claim invalid.
    #[test]
    fn a_swipe_without_a_touchpad_is_unmet_and_one_refused_half_way_lifts_its_fingers_still() {
        let mut padless = Keyed::new(Vec::new());
        padless.refuse_touchpad = true;
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut padless);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "the virtual touchpad was not attached: no compositor said it took /dev/input/event23 within 10s"
            ]
        );
        assert_eq!(padless.asked, ["attach", "attach touchpad", "detach"]);
        let lifted_still = [
            "recorded",
            "pause 200000",
            "touch 8",
            "pause 10000",
            "pause 1000000",
            "detach",
        ];
        // The second untimed step refused.
        let mut early = Keyed::new(vec![smooth()]);
        early.refused = Some(3);
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut early);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            early.asked[3..],
            [
                "touch 16",
                "pause 10000",
                "touch 11",
                "pause 10000",
                "touch 11",
            ]
            .into_iter()
            .chain(lifted_still)
            .collect::<Vec<_>>()
        );
        // The eighth frame refused: four timed steps sent, a fling's speed
        // in the history; the untimed two, the four and the one refused.
        let mut late = Keyed::new(vec![smooth()]);
        late.refused = Some(8);
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut late);
        assert_eq!(record.verdict, Verdict::Invalid);
        let tail = late.asked.len() - lifted_still.len();
        assert_eq!(late.asked[tail..], lifted_still);
        assert_eq!(late.asked[tail - 1], "touch 11");
        assert_eq!(
            late.asked
                .iter()
                .filter(|asked| *asked == "touch 11")
                .count(),
            7
        );
        assert!(
            !late.asked.iter().any(|asked| asked.starts_with("key ")),
            "no workspace is switched back: {:?}",
            late.asked
        );
        // The trace recorded so far unread: no step is timed, the fingers
        // after the untimed steps lifted still.
        let mut untold = Keyed::new(vec![smooth()]);
        untold.so_far = None;
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut untold);
        assert_eq!(record.verdict, Verdict::Invalid);
        let tail = untold.asked.len() - lifted_still.len();
        assert_eq!(untold.asked[tail..], lifted_still);
        assert_eq!(untold.asked[tail - 1], "so far");
        // A panel whose blanks keep 25 ms: steps a refresh apart would let
        // go at 0.52 units a millisecond, below the fling, and the desktop
        // slide back. No step is timed; the fingers are lifted still.
        let mut slow_panel = Keyed::new(vec![smooth()]);
        slow_panel.so_far = Some(slow());
        let record = measured(Animation::WorkspaceSwipe, &ATOMOS, 1, &mut slow_panel);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            [
                "run 1 was not driven and recorded: the display's refresh, 25000000 ns by its blanks, is longer than the 20000000 ns at which a step of the swipe's a refresh still flings the desktop on: no step was timed, and the fingers were lifted still"
            ]
        );
        let tail = slow_panel.asked.len() - lifted_still.len();
        assert_eq!(slow_panel.asked[tail..], lifted_still);
        assert_eq!(slow_panel.asked[tail - 1], "so far");
        assert!(
            !slow_panel
                .asked
                .iter()
                .any(|asked| asked.starts_with("until ")),
            "{:?}",
            slow_panel.asked
        );
    }
}
