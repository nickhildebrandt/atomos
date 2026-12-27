// SPDX-License-Identifier: Apache-2.0

//! `app-motion`: every motion of the desktop's apps a keyboard starts,
//! run on the machine's own panel at its own refresh and judged by the
//! kernel's trace (decision 0225) against decision 0257's table of
//! motions -- the owner's "uniform everywhere, and smooth"
//! (D-20261223-0742-3, roadmap M12.94; rules R20.6 and R20.11, the
//! desktop-quality FL-3, FL-17 and FL-20 to FL-22).
//!
//! **What a step is.** An app, by its identifier, and one change of what
//! its window shows: a view crossfaded, a dialog opened or closed, a bar
//! disclosed, a place's items faded in, a menu shown. Each step names the
//! keys that lead up to it from the app's first view, the keys that start
//! it, and the keys that take the app back to its first view; and the kind
//! of decision 0257 it is, which gives the duration it is judged over.
//! Keys are pressed by their place on the keyboard: a QWERTY or QWERTZ
//! layout -- the test laptop's German among them -- gives each the meaning
//! the apps' shortcuts name (a letter of the Latin row, a digit, an arrow,
//! a function key, Escape, Return, the comma); AZERTY or Dvorak would not,
//! and the shortcuts window's `Ctrl+?`, which even QWERTZ moves, is not
//! asked.
//!
//! **How it starts from a state it knows.** The app is started anew before
//! its step's runs ([`crate::apps`]): its new window is in front, focused,
//! and shows its first view. The keys that lead up are pressed with the
//! recording already running, and the trigger is marked [`QUIET`] after
//! them, so that what they started has ended; a run whose screen latched a
//! new frame in the [`AT_REST`] before the trigger is said not to have
//! been at rest -- a text cursor's blink does that.
//!
//! **The text cursor's blink.** A focused text's caret blinks as the
//! person set it; the harness changes nothing of theirs. Its fades are
//! told from the motion by GTK's own rhythm ([`crate::blink`]): a frame in
//! a fade is not the motion's, a run whose first new frame lies in one has
//! no first frame judged, and one whose motion reaches into a fade before
//! its duration has passed has no length judged -- each said, and counted
//! as `blinked-runs`. A step that keeps nothing judged is not judged, and
//! says so. Each run records [`TAIL`] past its duration, a whole blink
//! cycle, so that a fade that joins the motion's end has its next one in
//! the trace, which proves it.
//!
//! **Why the way back is recorded too.** The keys that take the app back
//! are pressed inside the recording, after an `input key` mark, and what
//! they draw is not the step's. A recording whose only new frame is the
//! step's -- a menu shown at once -- says nothing: the fluidity harness
//! knows the primary plane by its changes, and one frame is none
//! (`atomos_frametrace::frames`, decision 0225). The way back adds the
//! second.
//!
//! **What a run measures** (`atomos_frametrace`):
//! - the first frame: from the trigger to the blank of the first new frame
//!   submitted after it -- the time a person waits for the screen to
//!   answer -- gated at two refreshes at the 95th percentile (FL-3);
//! - the motion: its new frames from the first to the last. A blank inside
//!   it without a new frame is dropped, gated at none (FL-20). A stillness
//!   of [`STILL_BLANKS`] refreshes or more ends it only once its duration
//!   and two refreshes have passed since its first frame: a frame within
//!   them after a stillness is the motion's own, and the stillness a freeze
//!   whose blanks were dropped;
//! - its length, from its first frame to its last, held to the kind's
//!   duration and two refreshes, one for each end's blank -- a motion that
//!   runs long departs from the one standard as much as one that stutters
//!   -- and to at least half the duration, under which a change was not
//!   animated (FL-21).
//!
//! **Why the motion ends where its pixels do.** GTK draws only what
//! changed, and the end of an eased motion changes less than a pixel a
//! frame: a revealer's ease-out cubic brings a 50-pixel bar within a
//! pixel of its end at 73 % of its 250 ms, and a spring settles likewise.
//! Those last refreshes draw nothing, and a person sees nothing move in
//! them, so the motion's frames are counted between its first and its
//! last, not over the duration -- the fluidity harness's own rule
//! (`run::judged`), which asks a frame at every blank of the duration, is
//! made for the compositor's motions, which draw every frame. Half the
//! duration lies below what any eased motion shows and above a change made
//! at once (a frame or three).
//!
//! **The durations** are decision 0257's: atomos's own transitions take
//! the one duration, 200 ms (`atomos-motion`'s `MILLISECONDS`); what the
//! toolkit moves itself takes the toolkit's. libadwaita's springs end at
//! the duration libadwaita estimates for them (`adw-spring-animation.c`,
//! `calculate_duration`: the envelope's decay to the spring's epsilon,
//! `-ln(epsilon) / (damping ratio x sqrt(stiffness / mass))`): a dialog's
//! floating sheet (damping ratio 0.62, mass 1, stiffness 500, epsilon
//! 0.01, initial velocity none, `adw-floating-sheet.c`, libadwaita 1.7.0
//! to 1.7.6 alike) opens in 332 ms; closing, the same spring is clamped
//! (`adw_spring_animation_set_clamp` with the sheet closing), and a clamped
//! spring ends at the first whole millisecond it comes within the epsilon
//! of its end (`get_first_zero`): 126 ms. A revealer GTK makes takes its
//! own 250 ms. A popover or a menu is shown at once, so only its first
//! frame is judged.

use std::collections::BTreeMap;
use std::time::Duration;

use atomos_frametrace::batch;
use atomos_frametrace::frames::{self, Output};
use atomos_frametrace::marker::{Input, Marker};
use atomos_frametrace::run;
use atomos_frametrace::trace::{self, Kind as Event, Trace};
use atomos_statistics::{Level, Sample};
use atomos_syscall::uinput::{
    KEY_1, KEY_2, KEY_3, KEY_4, KEY_B, KEY_COMMA, KEY_DOWN, KEY_ENTER, KEY_ESCAPE, KEY_F, KEY_F10,
    KEY_I, KEY_K, KEY_LEFT, KEY_LEFT_ALT, KEY_LEFT_CTRL, KEY_LEFT_SHIFT, KEY_N, KEY_P, KEY_S,
    KEY_UP,
};
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use super::animation::nanoseconds;
use crate::apps;
use crate::blink::{BLINK_TIME, Fades};
use crate::command::Settings;
use crate::injection::{self, Blanks, Hardware, Recording, Typing};
use crate::input::Uinput;
use crate::machine::Machine;
use crate::pace::Wall;

/// The requirements the claim traces to.
pub const REQUIREMENTS: [&str; 11] = [
    "R20.6", "R20.11", "FL-3", "FL-17", "FL-20", "FL-21", "FL-22", "M12.94", "0257", "0225", "0263",
];

/// The runs of a step where the run names none.
pub const RUNS: u32 = 5;

/// The wait after an app was started anew, for its window to be shown and
/// its first view drawn: the slowest app's first view on the test laptop
/// was drawn 1.7 s after its start.
pub const SETTLING: Duration = Duration::from_secs(3);

/// The wait between the keys that lead up to a step and its trigger: the
/// longest motion they may start -- a dialog's opening, 332 ms, late by up
/// to 120 ms on the test laptop -- and a margin, so that the screen is at
/// rest when the trigger is marked.
pub const QUIET: Duration = Duration::from_millis(700);

/// The stretch before the trigger in which a run's screen must have
/// latched no new frame to have been at rest.
pub const AT_REST: Duration = Duration::from_millis(200);

/// How long the recording goes on after the step's duration before the
/// way back: the length is measured to the motion's real end, so a motion
/// that starts late and runs long still ends inside it; and a whole blink
/// cycle, so that a text cursor's fade that joins the motion's end has its
/// next fade in the trace ([`crate::blink`]).
pub const TAIL: Duration = BLINK_TIME;

/// How long the recording goes on after the keys of the way back, so
/// that it holds what they drew.
pub const CLOSING: Duration = Duration::from_millis(300);

/// The wait after a run's recording, the app back on its first view.
pub const REST: Duration = Duration::from_millis(800);

/// The refreshes without a new frame after which a motion past its
/// duration has ended: a tenth of a second at 60 Hz, the fluidity
/// prototype's idle gap.
pub const STILL_BLANKS: i64 = 6;

/// A key chord: its keys pressed in order and let go in the reverse.
pub type Chord = &'static [u16];

/// What a step is, by decision 0257's table, and so how long it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Content: peer views, or a view's states, crossfaded over the one
    /// duration.
    Content,
    /// Reload: a place's new items faded in over the one duration.
    Reload,
    /// Disclosure: a bar revealed by GTK's revealer, 250 ms.
    Disclosure,
    /// A dialog opened: libadwaita's floating sheet, 332 ms.
    DialogOpened,
    /// A dialog closed: the same spring clamped, 126 ms.
    DialogClosed,
    /// A popover or a menu shown, at once.
    Shown,
}

impl Kind {
    /// The word a record says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Content => "content",
            Self::Reload => "reload",
            Self::Disclosure => "disclosure",
            Self::DialogOpened => "dialog-opened",
            Self::DialogClosed => "dialog-closed",
            Self::Shown => "shown",
        }
    }

    /// How long it moves from its first frame; none for what is shown at
    /// once. atomos's own transitions take the desktop's one duration,
    /// `atomos-motion`'s, never a number of the harness's (decision 0257).
    #[must_use]
    pub fn duration(self) -> Option<Duration> {
        match self {
            Self::Content | Self::Reload => Some(Duration::from_millis(u64::from(
                atomos_motion::MILLISECONDS,
            ))),
            Self::Disclosure => Some(Duration::from_millis(250)),
            Self::DialogOpened => Some(Duration::from_millis(332)),
            Self::DialogClosed => Some(Duration::from_millis(126)),
            Self::Shown => None,
        }
    }
}

/// One change of what an app's window shows, started by keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// Its name, in kebab case.
    pub name: &'static str,
    /// What it is.
    pub kind: Kind,
    /// The chords that lead up to it from the app's first view.
    pub before: &'static [Chord],
    /// The chords that start it, pressed at once after the trigger.
    pub trigger: &'static [Chord],
    /// The chords that take the app back to its first view.
    pub after: &'static [Chord],
}

/// An app of the desktop and its steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct App {
    /// The word its measures are named by.
    pub word: &'static str,
    /// Its application identifier, which names its unit.
    pub identifier: &'static str,
    /// Its steps.
    pub steps: &'static [Step],
}

/// Why a step's runs were not weighed.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// A run's trace does not read.
    #[error("run {index}'s trace does not read")]
    Unread {
        /// The run, from 1.
        index: usize,
        /// Why.
        #[source]
        source: trace::Error,
    },
}

/// Escape.
const ESCAPE: Chord = &[KEY_ESCAPE];

/// Ctrl and a comma: the app's preferences (`app.preferences`).
const PREFERENCES_KEYS: Chord = &[KEY_LEFT_CTRL, KEY_COMMA];

/// The primary menu, shown by F10 (GTK's menu button marked `primary`),
/// and closed by Escape.
const MENU: Step = Step {
    name: "primary-menu",
    kind: Kind::Shown,
    before: &[],
    trigger: &[&[KEY_F10]],
    after: &[ESCAPE],
};

/// The app's preferences, by Ctrl+, (`app.preferences`).
const PREFERENCES: Step = Step {
    name: "preferences-dialog",
    kind: Kind::DialogOpened,
    before: &[],
    trigger: &[PREFERENCES_KEYS],
    after: &[ESCAPE],
};

/// The app's preferences closed again by Escape.
const PREFERENCES_CLOSED: Step = Step {
    name: "preferences-dialog-closed",
    kind: Kind::DialogClosed,
    before: &[PREFERENCES_KEYS],
    trigger: &[ESCAPE],
    after: &[],
};

/// The apps whose motions the claim runs, and each one's steps, every one
/// started by the app's own keys (`src/keys.rs` of each app's crate): every
/// app of the desktop that has a `.desktop` file. An app the machine does
/// not carry leaves its steps unmet, never failed.
///
/// A list a step names is not among them: no app's list moves by a key of
/// its own -- a list's rows change with a view (a crossfade or a reload,
/// here) or with what it lists, which no key starts. The Document
/// Scanner's keys that would start a scan (`Ctrl+1`, `Ctrl+F`, `Ctrl+M`)
/// are not pressed: a scan drives the machine's scanner.
pub const APPS: [App; 12] = [
    App {
        word: "clocks",
        identifier: "de.ts13.atomos.Clocks",
        steps: &[
            Step {
                name: "world-to-alarms",
                kind: Kind::Content,
                before: &[&[KEY_LEFT_ALT, KEY_1]],
                trigger: &[&[KEY_LEFT_ALT, KEY_2]],
                after: &[&[KEY_LEFT_ALT, KEY_1]],
            },
            Step {
                name: "alarms-to-stopwatch",
                kind: Kind::Content,
                before: &[&[KEY_LEFT_ALT, KEY_2]],
                trigger: &[&[KEY_LEFT_ALT, KEY_3]],
                after: &[&[KEY_LEFT_ALT, KEY_1]],
            },
            Step {
                name: "stopwatch-to-timer",
                kind: Kind::Content,
                before: &[&[KEY_LEFT_ALT, KEY_3]],
                trigger: &[&[KEY_LEFT_ALT, KEY_4]],
                after: &[&[KEY_LEFT_ALT, KEY_1]],
            },
            Step {
                name: "new-alarm-dialog",
                kind: Kind::DialogOpened,
                before: &[&[KEY_LEFT_ALT, KEY_2]],
                trigger: &[&[KEY_LEFT_CTRL, KEY_N]],
                after: &[ESCAPE, &[KEY_LEFT_ALT, KEY_1]],
            },
            MENU,
        ],
    },
    App {
        word: "system-settings",
        identifier: "de.ts13.atomos.SystemSettings",
        steps: &[
            Step {
                name: "next-panel",
                kind: Kind::Content,
                before: &[&[KEY_DOWN]],
                trigger: &[&[KEY_ENTER]],
                after: &[&[KEY_UP], &[KEY_ENTER]],
            },
            Step {
                name: "search-bar",
                kind: Kind::Disclosure,
                before: &[],
                trigger: &[&[KEY_LEFT_CTRL, KEY_F]],
                after: &[&[KEY_LEFT_CTRL, KEY_F]],
            },
            MENU,
        ],
    },
    App {
        word: "system-monitor",
        identifier: "de.ts13.atomos.SystemMonitor",
        steps: &[
            Step {
                name: "resources-to-processes",
                kind: Kind::Content,
                before: &[&[KEY_LEFT_ALT, KEY_1]],
                trigger: &[&[KEY_LEFT_ALT, KEY_2]],
                after: &[&[KEY_LEFT_ALT, KEY_1]],
            },
            Step {
                name: "processes-to-file-systems",
                kind: Kind::Content,
                before: &[&[KEY_LEFT_ALT, KEY_2]],
                trigger: &[&[KEY_LEFT_ALT, KEY_3]],
                after: &[&[KEY_LEFT_ALT, KEY_1]],
            },
            Step {
                name: "search-bar",
                kind: Kind::Disclosure,
                before: &[&[KEY_LEFT_ALT, KEY_2]],
                trigger: &[&[KEY_LEFT_CTRL, KEY_F]],
                after: &[ESCAPE, &[KEY_LEFT_ALT, KEY_1]],
            },
            PREFERENCES,
            MENU,
        ],
    },
    App {
        word: "files",
        identifier: "de.ts13.atomos.Files",
        steps: &[
            Step {
                name: "parent-folder",
                kind: Kind::Reload,
                before: &[],
                trigger: &[&[KEY_LEFT_ALT, KEY_UP]],
                after: &[&[KEY_LEFT_ALT, KEY_LEFT]],
            },
            Step {
                name: "back-to-the-folder",
                kind: Kind::Reload,
                before: &[&[KEY_LEFT_ALT, KEY_UP]],
                trigger: &[&[KEY_LEFT_ALT, KEY_LEFT]],
                after: &[],
            },
            Step {
                name: "grid-to-list",
                kind: Kind::Content,
                before: &[],
                trigger: &[&[KEY_LEFT_CTRL, KEY_1]],
                after: &[&[KEY_LEFT_CTRL, KEY_2]],
            },
            Step {
                name: "new-folder-dialog",
                kind: Kind::DialogOpened,
                before: &[],
                trigger: &[&[KEY_LEFT_CTRL, KEY_LEFT_SHIFT, KEY_N]],
                after: &[ESCAPE],
            },
            MENU,
        ],
    },
    App {
        word: "calculator",
        identifier: "de.ts13.atomos.Calculator",
        steps: &[
            Step {
                name: "basic-to-scientific",
                kind: Kind::Content,
                before: &[&[KEY_LEFT_CTRL, KEY_LEFT_ALT, KEY_B]],
                trigger: &[&[KEY_LEFT_CTRL, KEY_LEFT_ALT, KEY_S]],
                after: &[&[KEY_LEFT_CTRL, KEY_LEFT_ALT, KEY_B]],
            },
            Step {
                name: "basic-to-programming",
                kind: Kind::Content,
                before: &[&[KEY_LEFT_CTRL, KEY_LEFT_ALT, KEY_B]],
                trigger: &[&[KEY_LEFT_CTRL, KEY_LEFT_ALT, KEY_P]],
                after: &[&[KEY_LEFT_CTRL, KEY_LEFT_ALT, KEY_B]],
            },
            PREFERENCES,
            PREFERENCES_CLOSED,
            MENU,
        ],
    },
    App {
        word: "text-editor",
        identifier: "de.ts13.atomos.TextEditor",
        steps: &[
            Step {
                name: "search-bar",
                kind: Kind::Disclosure,
                before: &[],
                trigger: &[&[KEY_LEFT_CTRL, KEY_F]],
                after: &[ESCAPE],
            },
            Step {
                name: "go-to-line",
                kind: Kind::Disclosure,
                before: &[],
                trigger: &[&[KEY_LEFT_CTRL, KEY_I]],
                after: &[ESCAPE],
            },
            Step {
                name: "open-popover",
                kind: Kind::Shown,
                before: &[],
                trigger: &[&[KEY_LEFT_CTRL, KEY_K]],
                after: &[ESCAPE],
            },
            PREFERENCES,
            MENU,
        ],
    },
    App {
        word: "console",
        identifier: "de.ts13.atomos.Console",
        steps: &[
            Step {
                name: "search-bar",
                kind: Kind::Disclosure,
                before: &[],
                trigger: &[&[KEY_LEFT_CTRL, KEY_LEFT_SHIFT, KEY_F]],
                after: &[&[KEY_LEFT_CTRL, KEY_LEFT_SHIFT, KEY_F]],
            },
            PREFERENCES,
        ],
    },
    App {
        word: "camera",
        identifier: "de.ts13.atomos.Camera",
        steps: &[PREFERENCES, MENU],
    },
    App {
        word: "sound-recorder",
        identifier: "de.ts13.atomos.SoundRecorder",
        steps: &[PREFERENCES, MENU],
    },
    App {
        word: "archive-manager",
        identifier: "de.ts13.atomos.ArchiveManager",
        steps: &[
            Step {
                name: "new-archive-dialog",
                kind: Kind::DialogOpened,
                before: &[],
                trigger: &[&[KEY_LEFT_CTRL, KEY_N]],
                after: &[ESCAPE],
            },
            MENU,
        ],
    },
    App {
        word: "weather",
        identifier: "de.ts13.atomos.Weather",
        steps: &[
            Step {
                name: "places-popover",
                kind: Kind::Shown,
                before: &[],
                trigger: &[&[KEY_LEFT_CTRL, KEY_F]],
                after: &[ESCAPE],
            },
            MENU,
        ],
    },
    App {
        word: "document-scanner",
        identifier: "de.ts13.atomos.DocumentScanner",
        steps: &[PREFERENCES, MENU],
    },
];

/// What starts an app anew.
pub trait Restarting {
    /// The app `identifier` started anew: its window in front and focused,
    /// on its first view.
    ///
    /// # Errors
    ///
    /// [`apps::Error`], naming what failed.
    fn restart(&mut self, identifier: &str) -> Result<(), apps::Error>;
}

/// The person's apps on the machine, started anew through the person's
/// service manager.
#[derive(Debug)]
pub struct Manager<'a> {
    machine: &'a Machine,
}

impl<'a> Manager<'a> {
    /// The apps of the person at `machine`'s screen.
    #[must_use]
    pub const fn of(machine: &'a Machine) -> Self {
        Self { machine }
    }
}

impl Restarting for Manager<'_> {
    fn restart(&mut self, identifier: &str) -> Result<(), apps::Error> {
        apps::restarted(self.machine, identifier)
    }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Conclusion {
    let mut drive = Hardware::new(machine, Uinput::of(machine), Wall);
    let mut manager = Manager::of(machine);
    measured(
        &APPS,
        settings.samples.unwrap_or(RUNS),
        &mut drive,
        &mut manager,
    )
}

/// The quantile at `level` of `values`, to the nearest nanosecond, by
/// atomos-statistics' one definition; none of no value.
fn quantile(values: &[i64], level: Level) -> Option<i64> {
    Sample::of_integers(values)
        .ok()
        .map(|sample| sample.quantile_rounded(level))
}

/// `value` as a count a measure holds.
fn counted(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// The record of the claim with `verdict`, `measures` and `evidence`.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Conclusion {
    Conclusion {
        claim: "app-motion".to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// The claim over `apps`, `runs` runs a step, driven through `drive`, the
/// apps started anew by `manager`.
pub fn measured(
    apps: &[App],
    runs: u32,
    drive: &mut (impl Typing + Recording),
    manager: &mut impl Restarting,
) -> Conclusion {
    let node = match drive.attach_keyboard() {
        Ok(node) => node,
        Err(error) => {
            let verdict = if error.absent() {
                Verdict::Unmet
            } else {
                Verdict::Invalid
            };
            return record(
                verdict,
                Vec::new(),
                vec![format!(
                    "the virtual keyboard was not attached: {}",
                    atomos_error::said(&error)
                )],
            );
        }
    };
    let mut judged = Vec::new();
    for app in apps {
        for step in app.steps {
            judged.push(stepped(app, step, runs, drive, manager));
        }
    }
    let detached = drive.detach();
    let mut evidence = vec![format!(
        "the virtual keyboard was read by the compositor as {node}; each app started anew before each of its steps, {runs} runs a step; the person's settings as they are, a text cursor's fades told apart by GTK's rhythm"
    )];
    if let Err(error) = &detached {
        evidence.push(format!(
            "the virtual keyboard was not taken away: {}",
            atomos_error::said(error)
        ));
    }
    concluded(&judged, detached.is_ok(), evidence)
}

/// A step, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Judged {
    /// The app's word.
    app: &'static str,
    /// The step's name.
    step: &'static str,
    /// Its kind.
    kind: Kind,
    /// Its verdict.
    verdict: Verdict,
    /// Its numbers, named without the app's and the step's words.
    measures: Vec<Measure>,
    /// What was found, said.
    said: String,
}

/// The claim's record, from each step's judgement: failed where a step
/// failed, invalid where one could not be measured or was not judged, or
/// the keyboard stayed (not `undone`), unmet where no step's app was there,
/// held otherwise.
fn concluded(judged: &[Judged], undone: bool, mut evidence: Vec<String>) -> Conclusion {
    let count = |verdict: Verdict| judged.iter().filter(|step| step.verdict == verdict).count();
    let dropped: i64 = judged
        .iter()
        .flat_map(|step| &step.measures)
        .filter(|measure| measure.name == "dropped")
        .map(|measure| measure.value)
        .sum();
    let mut measures = vec![
        Measure::new("dropped", dropped, Unit::Count),
        Measure::new("steps", counted(judged.len()), Unit::Count),
        Measure::new("steps-held", counted(count(Verdict::Held)), Unit::Count),
        Measure::new("steps-failed", counted(count(Verdict::Failed)), Unit::Count),
        Measure::new(
            "steps-invalid",
            counted(count(Verdict::Invalid)),
            Unit::Count,
        ),
        Measure::new("steps-unmet", counted(count(Verdict::Unmet)), Unit::Count),
    ];
    for step in judged {
        measures.extend(step.measures.iter().map(|measure| {
            Measure::new(
                &format!("{}-{}-{}", step.app, step.step, measure.name),
                measure.value,
                measure.unit,
            )
        }));
        evidence.push(format!(
            "{} {} ({}): {}: {}",
            step.app,
            step.step,
            step.kind.word(),
            step.verdict.word(),
            step.said
        ));
    }
    let verdict = if count(Verdict::Failed) > 0 {
        Verdict::Failed
    } else if count(Verdict::Invalid) > 0 || !undone {
        Verdict::Invalid
    } else if count(Verdict::Held) == 0 {
        Verdict::Unmet
    } else {
        Verdict::Held
    };
    record(verdict, measures, evidence)
}

/// One step: its app started anew, its runs driven, each one's trace
/// judged and the runs together.
fn stepped(
    app: &App,
    step: &Step,
    runs: u32,
    drive: &mut (impl Typing + Recording),
    manager: &mut impl Restarting,
) -> Judged {
    let judged = |verdict, measures, said| Judged {
        app: app.word,
        step: step.name,
        kind: step.kind,
        verdict,
        measures,
        said,
    };
    if let Err(error) = manager.restart(app.identifier) {
        let verdict = if error.absent() {
            Verdict::Unmet
        } else {
            Verdict::Invalid
        };
        return judged(
            verdict,
            Vec::new(),
            format!(
                "{} was not started anew: {}",
                app.identifier,
                atomos_error::said(&error)
            ),
        );
    }
    drive.pause(SETTLING);
    let mut traces = Vec::new();
    for index in 1..=runs {
        match ran(app, step, drive) {
            Ok(text) => traces.push(text),
            Err(error) => {
                return judged(
                    Verdict::Invalid,
                    Vec::new(),
                    format!(
                        "run {index} was not driven and recorded: {}",
                        atomos_error::said(&error)
                    ),
                );
            }
        }
    }
    let (verdict, measures, said) = weighed(step.kind, &traces);
    judged(verdict, measures, said)
}

/// `chords` pressed in order, each chord's keys let go in the reverse; at
/// the first key refused, every key of its chord still held is let go and
/// nothing after it pressed.
fn typed(drive: &mut impl Typing, chords: &[Chord]) -> Result<(), injection::Error> {
    for chord in chords {
        let mut held = Vec::new();
        let mut refused = None;
        for &code in *chord {
            match drive.press(code, true) {
                Ok(()) => held.push(code),
                Err(error) => {
                    refused = Some(error);
                    break;
                }
            }
        }
        let mut released = Ok(());
        for &code in held.iter().rev() {
            if let Err(error) = drive.press(code, false) {
                released = released.and(Err(error));
            }
        }
        if let Some(error) = refused {
            return Err(error);
        }
        released?;
    }
    Ok(())
}

/// One run of `step`: its trace. The keys that take the app back are
/// pressed, and the recording stopped and taken away, whatever failed.
fn ran(
    app: &App,
    step: &Step,
    drive: &mut (impl Typing + Recording),
) -> Result<String, injection::Error> {
    drive.record(Blanks::Every)?;
    let started = typed(drive, step.before)
        .and_then(|()| {
            drive.pause(QUIET);
            drive.mark(&Marker::Trigger(format!("{}-{}", app.word, step.name)))
        })
        .and_then(|()| typed(drive, step.trigger))
        .map(|()| drive.pause(step.kind.duration().unwrap_or(Duration::ZERO) + TAIL));
    let marked = drive.mark(&Marker::Input(Input::Key));
    let back = typed(drive, step.after);
    drive.pause(CLOSING);
    let trace = drive.recorded();
    drive.pause(REST);
    let text = started.and(trace)?;
    marked.and(back).map(|()| text)
}

/// What one run's trace shows of the step.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// Why the run does not count; none where it does.
    invalid: Vec<String>,
    /// Whether a new frame was latched in the [`AT_REST`] before the
    /// trigger.
    restless: bool,
    /// Whether a new frame came after the trigger, before the way back.
    answered: bool,
    /// What a text cursor's fade left unjudged, said; none where it left
    /// nothing.
    blinked: Option<String>,
    /// From the trigger to its first new frame's blank, where a fade did
    /// not cover it.
    first_ns: Option<i64>,
    /// From the first new frame's blank to the motion's last, where the
    /// motion did not reach a fade within its duration.
    length_ns: Option<i64>,
    /// The blanks from each new frame of the motion to the next.
    gaps: Vec<i64>,
    /// The blanks' period.
    refresh_ns: Option<i64>,
}

impl Seen {
    /// The blanks inside the motion without a new frame.
    fn dropped(&self) -> i64 {
        self.gaps.iter().map(|gap| (gap - 1).max(0)).sum()
    }
}

/// The time of `trace`'s trigger, and of the way back's mark after it,
/// where it has them.
fn marks(trace: &Trace) -> (Option<i64>, Option<i64>) {
    let trigger = trace.events.iter().find_map(|event| match &event.kind {
        Event::Marker(Marker::Trigger(_)) => Some(event.time_ns),
        _ => None,
    });
    let back = trigger.and_then(|trigger| {
        trace.events.iter().find_map(|event| match &event.kind {
            Event::Marker(Marker::Input(_)) if event.time_ns >= trigger => Some(event.time_ns),
            _ => None,
        })
    });
    (trigger, back)
}

/// The run's trace `trace` of a step that moves for `duration_ns`, or is
/// shown at once, seen.
fn seen(trace: &Trace, duration_ns: Option<i64>) -> Seen {
    let mut seen = Seen {
        invalid: Vec::new(),
        restless: false,
        answered: false,
        blinked: None,
        first_ns: None,
        length_ns: None,
        gaps: Vec::new(),
        refresh_ns: None,
    };
    let output = match frames::output(trace) {
        Ok(output) => output,
        Err(refused) => {
            seen.invalid.push(refused.to_string());
            return seen;
        }
    };
    seen.invalid.extend(
        run::invalidities(trace, &output)
            .iter()
            .map(ToString::to_string),
    );
    // Every bound of the run is counted in refreshes: a trace whose blanks
    // give no period cannot be judged, and holds nothing.
    let Some(refresh) = output.refresh_ns().filter(|refresh| *refresh > 0) else {
        seen.invalid.push(
            "the trace holds no two blanks one after the other: no refresh period".to_owned(),
        );
        return seen;
    };
    seen.refresh_ns = Some(refresh);
    let (Some(trigger_ns), back) = marks(trace) else {
        seen.invalid
            .push("no trigger is marked in the trace".to_owned());
        return seen;
    };
    let rest_from = trigger_ns.saturating_sub(nanoseconds(AT_REST));
    let mut shown = Vec::new();
    let mut recorded = Vec::new();
    for (blank, submitted) in latched(&output) {
        if back.is_some_and(|back| submitted >= back) {
            continue;
        }
        recorded.push(blank);
        if submitted < trigger_ns {
            seen.restless |= blank >= rest_from && blank < trigger_ns;
        } else {
            shown.push(blank);
        }
    }
    let fades = Fades::seen(&recorded, refresh);
    let Some(&first) = shown.first() else {
        return seen;
    };
    seen.answered = true;
    if fades.covers(first) {
        seen.blinked = Some("its first new frame lies in a text cursor's fade".to_owned());
        return seen;
    }
    // Within its duration and a refresh for each end's blank, a frame
    // after a stillness is the motion's own: the stillness froze it.
    let until = duration_ns.map_or(first, |duration| {
        first.saturating_add(duration).saturating_add(2 * refresh)
    });
    let mut last = first;
    for &blank in &shown[1..] {
        if fades.covers(blank) {
            // A fade's frames are the blink's; one that comes within the
            // motion's duration hides where the motion ended.
            if blank <= until {
                seen.blinked = Some(format!(
                    "its motion reached a text cursor's fade {:.1} ms after its first frame",
                    millis(blank - first)
                ));
            }
            break;
        }
        let blanks = (blank - last + refresh / 2) / refresh;
        if blanks > STILL_BLANKS && blank > until {
            break;
        }
        seen.gaps.push(blanks);
        last = blank;
    }
    seen.first_ns = Some(first - trigger_ns);
    if seen.blinked.is_none() {
        seen.length_ns = Some(last - first);
    }
    seen
}

/// Each new frame of `output`: the blank it was latched at, and when it
/// was submitted (its blank's time where the trace says no commit).
fn latched(output: &Output) -> Vec<(i64, i64)> {
    output
        .new_frames()
        .map(|flip| {
            let blank = output
                .vblank(flip.sequence)
                .map_or(flip.delivered_ns, |vblank| vblank.time_ns);
            (blank, flip.frame_submitted_ns.unwrap_or(blank))
        })
        .collect()
}

/// `values` in milliseconds, said in the runs' order: `-` where a run has
/// none.
fn by_run(values: &[Option<i64>]) -> String {
    values
        .iter()
        .map(|value| value.map_or_else(|| "-".to_owned(), |value| format!("{:.1}", millis(value))))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `nanoseconds` in milliseconds, as a person reads them.
#[expect(
    clippy::cast_precision_loss,
    reason = "a time said to a tenth of a millisecond, far inside f64's 52 bits"
)]
fn millis(nanoseconds: i64) -> f64 {
    nanoseconds as f64 / 1e6
}

/// The traces `texts` of a step that moves for `duration_ns` read, each
/// with what it shows.
///
/// # Errors
///
/// [`Error::Unread`] for the first that does not read.
fn traced(texts: &[String], duration_ns: Option<i64>) -> Result<Vec<Seen>, Error> {
    let mut runs = Vec::new();
    for (index, text) in (1..).zip(texts) {
        let read = trace::read(text).map_err(|source| Error::Unread { index, source })?;
        runs.push(seen(&read, duration_ns));
    }
    Ok(runs)
}

/// The valid runs `valid` of a step that moves for `duration_ns`: the
/// frames dropped inside each motion, and its length held to between half
/// the duration and the duration and two refreshes; the frames dropped,
/// and the gaps between new frames, said; what failed is added to
/// `findings`.
fn moving(valid: &[&Seen], duration_ns: i64, findings: &mut Vec<String>) -> (i64, String) {
    let dropped: i64 = valid.iter().map(|seen| seen.dropped()).sum();
    let dropping = valid.iter().filter(|seen| seen.dropped() > 0).count();
    if dropped > 0 {
        findings.push(format!("{dropped} frames were dropped in {dropping} runs"));
    }
    let lengths = valid.iter().filter_map(|seen| seen.length_ns);
    let refresh_ns = valid.iter().find_map(|seen| seen.refresh_ns);
    if let (Some(longest), Some(refresh)) = (lengths.clone().max(), refresh_ns) {
        let bound = duration_ns + 2 * refresh;
        if longest > bound {
            findings.push(format!(
                "the motion ran {:.1} ms at the longest, above its {:.1} ms and two refreshes, {:.1} ms",
                millis(longest),
                millis(duration_ns),
                millis(bound)
            ));
        }
    }
    if let Some(shortest) = lengths.min()
        && shortest * 2 < duration_ns
    {
        findings.push(format!(
            "the motion ran {:.1} ms at the shortest, under half its {:.1} ms: it was not animated",
            millis(shortest),
            millis(duration_ns)
        ));
    }
    let gaps: Vec<String> = valid
        .iter()
        .filter(|seen| seen.first_ns.is_some())
        .map(|seen| {
            let mut counts = BTreeMap::new();
            for gap in &seen.gaps {
                *counts.entry(*gap).or_insert(0_usize) += 1;
            }
            counts
                .iter()
                .map(|(blanks, times)| format!("{blanks}x{times}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    (
        dropped,
        format!(
            "gaps between new frames, in blanks x times, by run: [{}]",
            gaps.join("] [")
        ),
    )
}

/// The runs of a step of `kind`, their traces `texts`, weighed together:
/// its verdict, its measures and what was found, said.
fn weighed(kind: Kind, texts: &[String]) -> (Verdict, Vec<Measure>, String) {
    let duration_ns = kind.duration().map(nanoseconds);
    let runs = match traced(texts, duration_ns) {
        Ok(runs) => runs,
        Err(error) => return (Verdict::Invalid, Vec::new(), atomos_error::said(&error)),
    };
    let valid: Vec<&Seen> = runs.iter().filter(|seen| seen.invalid.is_empty()).collect();
    let restless = valid.iter().filter(|seen| seen.restless).count();
    let firsts: Vec<i64> = valid.iter().filter_map(|seen| seen.first_ns).collect();
    let lengths: Vec<i64> = valid.iter().filter_map(|seen| seen.length_ns).collect();
    let unanswered = valid.iter().filter(|seen| !seen.answered).count();
    let blinked: Vec<String> = (1..)
        .zip(&runs)
        .filter(|(_, seen)| seen.invalid.is_empty())
        .filter_map(|(index, seen)| {
            seen.blinked
                .as_ref()
                .map(|blinked| format!("run {index}: {blinked}"))
        })
        .collect();
    let refresh_ns = valid.iter().find_map(|seen| seen.refresh_ns);
    let first_p95 = quantile(&firsts, Level::percent::<95>());
    let mut measures = vec![
        Measure::new("valid-runs", counted(valid.len()), Unit::Count),
        Measure::new("unanswered-runs", counted(unanswered), Unit::Count),
        Measure::new("restless-runs", counted(restless), Unit::Count),
        Measure::new("blinked-runs", counted(blinked.len()), Unit::Count),
    ];
    for (name, value) in [
        ("first-frame-p95", first_p95),
        ("first-frame-median", quantile(&firsts, Level::MEDIAN)),
        ("length-median", quantile(&lengths, Level::MEDIAN)),
        ("length-max", lengths.iter().copied().max()),
        ("refresh", refresh_ns),
    ] {
        if let Some(value) = value {
            measures.push(Measure::new(name, value, Unit::Nanoseconds));
        }
    }
    let fades = if blinked.is_empty() {
        String::new()
    } else {
        format!(
            "; a text cursor's fades left {} runs judged in part: {}",
            blinked.len(),
            blinked.join("; ")
        )
    };
    let summary = format!(
        "{} of {} runs valid, {restless} not at rest before the keys; first frames by run [{}] ms, lengths by run [{}] ms{fades}",
        valid.len(),
        texts.len(),
        by_run(&runs.iter().map(|seen| seen.first_ns).collect::<Vec<_>>()),
        by_run(&runs.iter().map(|seen| seen.length_ns).collect::<Vec<_>>()),
    );
    if texts.is_empty() || valid.len() * 1000 < texts.len() * batch::LEAST_VALID_PER_MILLE {
        let reasons: Vec<String> = runs
            .iter()
            .flat_map(|seen| seen.invalid.iter().cloned())
            .collect();
        return (
            Verdict::Invalid,
            measures,
            format!("{summary}; too few runs valid: {}", reasons.join("; ")),
        );
    }
    // A step the fades left nothing of -- no first frame, or for a motion
    // no length -- is not judged: neither held nor failed by them.
    let unjudged = firsts.is_empty() || (duration_ns.is_some() && lengths.is_empty());
    if !blinked.is_empty() && unjudged && unanswered < valid.len() {
        return (
            Verdict::Invalid,
            measures,
            format!(
                "{summary}; not judged: the text cursor's fades covered what the step is judged by"
            ),
        );
    }
    let mut findings = Vec::new();
    if unanswered > 0 {
        findings.push(format!(
            "{unanswered} runs showed no new frame after the keys"
        ));
    }
    if let (Some(p95), Some(refresh)) = (first_p95, refresh_ns)
        && p95 > 2 * refresh
    {
        findings.push(format!(
            "the first frame came {:.1} ms after the keys at the 95th percentile, above two refreshes, {:.1} ms",
            millis(p95),
            millis(2 * refresh)
        ));
    }
    let Some(duration_ns) = duration_ns else {
        measures.insert(0, Measure::new("dropped", 0, Unit::Count));
        return verdicted(measures, summary, findings, None);
    };
    let (dropped, gaps) = moving(&valid, duration_ns, &mut findings);
    measures.insert(0, Measure::new("dropped", dropped, Unit::Count));
    measures.push(Measure::new("duration", duration_ns, Unit::Nanoseconds));
    verdicted(measures, summary, findings, Some(gaps))
}

/// A step's verdict -- failed where anything was found, held otherwise --
/// with its measures and what was found, said after `summary` and before
/// `gaps`.
fn verdicted(
    measures: Vec<Measure>,
    summary: String,
    findings: Vec<String>,
    gaps: Option<String>,
) -> (Verdict, Vec<Measure>, String) {
    let verdict = if findings.is_empty() {
        Verdict::Held
    } else {
        Verdict::Failed
    };
    let said = std::iter::once(summary)
        .chain(findings)
        .chain(gaps)
        .collect::<Vec<_>>()
        .join("; ");
    (verdict, measures, said)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_frametrace::marker::Marker;
    use atomos_frametrace::scene::Scene;
    use atomos_syscall::uinput::{KEY_1, KEY_2, KEY_ESCAPE, KEY_F10, KEY_LEFT_ALT};
    use atomos_test_record::{Conclusion, Verdict};

    use super::{APPS, App, Kind, Manager, Restarting, Step, measured, run};
    use crate::apps;
    use crate::command::Settings;
    use crate::injection::{self, Blanks, Drive, Recording, Typing};
    use crate::machine::Machine;
    use crate::manager;
    use crate::session::COMPOSITOR;

    /// A crossfade from Alt+1 to Alt+2 and back.
    const CROSSFADE: Step = Step {
        name: "one-to-two",
        kind: Kind::Content,
        before: &[&[KEY_LEFT_ALT, KEY_1]],
        trigger: &[&[KEY_LEFT_ALT, KEY_2]],
        after: &[&[KEY_LEFT_ALT, KEY_1]],
    };

    /// A menu F10 shows and Escape closes.
    const SHOWN: Step = Step {
        name: "menu",
        kind: Kind::Shown,
        before: &[],
        trigger: &[&[KEY_F10]],
        after: &[&[KEY_ESCAPE]],
    };

    /// An app of `steps`.
    const fn app(steps: &'static [Step]) -> App {
        App {
            word: "clocks",
            identifier: "de.ts13.atomos.Clocks",
            steps,
        }
    }

    /// A machine the claim drives by script: each recording's trace taken
    /// in turn, the `refused`th key press refused, the keyboard attached as
    /// `attach` says, each restart answered as `restart` says, and every
    /// call noted.
    #[derive(Debug)]
    struct Scripted {
        traces: Vec<String>,
        refused: Option<usize>,
        attach: fn() -> Result<String, injection::Error>,
        restart: fn() -> Result<(), apps::Error>,
        refuse_detach: bool,
        presses: usize,
        asked: Vec<String>,
    }

    impl Scripted {
        fn new(traces: Vec<String>) -> Self {
            Self {
                traces,
                refused: None,
                attach: || Ok("/dev/input/event18".to_owned()),
                restart: || Ok(()),
                refuse_detach: false,
                presses: 0,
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
            self.asked.push("attach".to_owned());
            (self.attach)()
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

    impl Recording for Scripted {
        fn record(&mut self, blanks: Blanks) -> Result<(), injection::Error> {
            assert_eq!(blanks, Blanks::Every);
            self.asked.push("record".to_owned());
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

    impl Restarting for Scripted {
        fn restart(&mut self, identifier: &str) -> Result<(), apps::Error> {
            self.asked.push(format!("restart {identifier}"));
            (self.restart)()
        }
    }

    /// The claim over `apps`, `runs` a step, driven by `scripted`, its
    /// restarts noted first.
    fn claimed(apps: &[App], runs: u32, scripted: &mut Scripted) -> Conclusion {
        let mut manager = Scripted::new(Vec::new());
        manager.restart = scripted.restart;
        let record = measured(apps, runs, scripted, &mut manager);
        scripted.asked.splice(0..0, manager.asked);
        record
    }

    /// A run's scene: a frame at each blank `frames` says from the one
    /// after the trigger's, committed 4 ms before it; then the way back's
    /// mark and its own frame, 30 blanks after the first.
    fn scene(frames: &[bool]) -> Scene {
        let mut padded = frames.to_vec();
        padded.resize(padded.len().max(32), false);
        let mut scene = Scene::animation(&padded, 4_000, 50);
        scene.mark(Scene::blank_us(32), "frametrace input key");
        scene.frame(Scene::blank_us(33) - 4_000).flip(33, 60);
        scene
    }

    /// A run's trace, as [`scene`] lays it out.
    fn trace(frames: &[bool]) -> String {
        scene(frames).text()
    }

    /// A run's trace whose screen drew a frame just before the trigger: a
    /// text cursor's blink.
    fn restless(frames: &[bool]) -> String {
        let mut scene = scene(frames);
        scene.frame(Scene::blank_us(1) - 4_000).flip(1, 60);
        scene.text()
    }

    /// `text` without its lines that hold `held`.
    fn without(text: &str, held: &str) -> String {
        text.lines()
            .filter(|line| !line.contains(held))
            .flat_map(|line| [line, "\n"])
            .collect()
    }

    fn measure(record: &Conclusion, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    }

    /// Positive: a crossfade drawn at every refresh over its 200 ms, its
    /// first frame a refresh after the keys, holds; and each run presses
    /// what leads up, marks the trigger, presses what starts it, records
    /// past its end, marks and presses the way back inside the recording
    /// -- the app started anew once, before its runs.
    #[test]
    fn a_crossfade_drawn_at_every_refresh_holds_and_its_app_is_taken_back() {
        let mut scripted = Scripted::new(vec![trace(&[true; 13]); 2]);
        let record = claimed(&[app(&[CROSSFADE])], 2, &mut scripted);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "app-motion");
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(measure(&record, "steps-held"), Some(1));
        assert_eq!(measure(&record, "clocks-one-to-two-valid-runs"), Some(2));
        assert_eq!(measure(&record, "clocks-one-to-two-dropped"), Some(0));
        assert_eq!(
            measure(&record, "clocks-one-to-two-first-frame-p95"),
            Some(16_567_000)
        );
        assert_eq!(
            measure(&record, "clocks-one-to-two-length-max"),
            Some(200_004_000)
        );
        assert_eq!(
            measure(&record, "clocks-one-to-two-duration"),
            Some(200_000_000)
        );
        let chord = |key: u16| {
            [
                format!("key {KEY_LEFT_ALT} true"),
                format!("key {key} true"),
                format!("key {key} false"),
                format!("key {KEY_LEFT_ALT} false"),
            ]
        };
        let mut expected = vec![
            "restart de.ts13.atomos.Clocks".to_owned(),
            "attach".to_owned(),
            "pause 3000".to_owned(),
            "record".to_owned(),
        ];
        expected.extend(chord(KEY_1));
        expected.extend([
            "pause 700".to_owned(),
            "mark Trigger(\"clocks-one-to-two\")".to_owned(),
        ]);
        expected.extend(chord(KEY_2));
        expected.extend(["pause 1400".to_owned(), "mark Input(Key)".to_owned()]);
        expected.extend(chord(KEY_1));
        expected.extend([
            "pause 300".to_owned(),
            "recorded".to_owned(),
            "pause 800".to_owned(),
        ]);
        assert_eq!(scripted.asked[..expected.len()], expected[..]);
        assert_eq!(scripted.asked.last().map(String::as_str), Some("detach"));
        assert_eq!(
            record.evidence[1],
            "clocks one-to-two (content): held: 2 of 2 runs valid, 0 not at rest before the keys; first frames by run [16.6 16.6] ms, lengths by run [200.0 200.0] ms; gaps between new frames, in blanks x times, by run: [1x12] [1x12]"
        );
    }

    /// A blank without a new frame inside the crossfade fails it, and
    /// where it was is said by the gaps; an eased motion whose last
    /// refreshes draw nothing, as its pixels no longer change, holds, and
    /// a frame long after its duration -- a text cursor's blink -- is not
    /// its own.
    #[test]
    fn a_crossfade_that_drops_a_frame_fails_and_one_whose_tail_draws_nothing_holds() {
        let mut frames = [true; 13];
        frames[5] = false;
        let mut scripted = Scripted::new(vec![trace(&frames)]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(1));
        assert!(
            record.evidence[1].contains("1 frames were dropped in 1 runs"),
            "{record:?}"
        );
        assert!(
            record.evidence[1].ends_with("by run: [1x10 2x1]"),
            "{record:?}"
        );
        let mut tail = vec![true; 10];
        tail.resize(20, false);
        tail.push(true);
        let mut eased = Scripted::new(vec![trace(&tail)]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut eased);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(
            measure(&record, "clocks-one-to-two-length-max"),
            Some(150_003_000)
        );
    }

    /// A motion that stands still for longer than a motion's end and then
    /// goes on within its duration froze: every blank of the stillness is
    /// dropped.
    #[test]
    fn a_motion_that_freezes_within_its_duration_drops_every_blank_of_the_freeze() {
        let mut frames = vec![true; 3];
        frames.resize(10, false);
        frames.extend([true; 3]);
        let mut scripted = Scripted::new(vec![trace(&frames)]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(7));
        assert!(
            record.evidence[1].ends_with("by run: [1x4 8x1]"),
            "{record:?}"
        );
    }

    /// The boundary, past the duration: a frame after five refreshes
    /// without one is the motion's own, its blanks dropped; after six, the
    /// motion ended before it, and the frame is not its own.
    #[test]
    fn past_its_duration_six_still_refreshes_end_a_motion_and_five_do_not() {
        let mut five = vec![true; 10];
        five.resize(15, false);
        five.push(true);
        let mut scripted = Scripted::new(vec![trace(&five)]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(5));
        assert!(
            record.evidence[1].ends_with("by run: [1x9 6x1]"),
            "{record:?}"
        );
        let mut six = vec![true; 10];
        six.resize(16, false);
        six.push(true);
        let mut scripted = Scripted::new(vec![trace(&six)]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(
            measure(&record, "clocks-one-to-two-length-max"),
            Some(150_003_000)
        );
    }

    /// A first frame three refreshes after the keys is late, and only the
    /// first frame is: the motion's own frames are counted from it.
    #[test]
    fn a_late_first_frame_fails_by_itself_and_the_motion_is_counted_from_it() {
        let mut frames = vec![false, false];
        frames.extend([true; 13]);
        let mut scripted = Scripted::new(vec![trace(&frames)]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(
            measure(&record, "clocks-one-to-two-first-frame-p95"),
            Some(49_901_000)
        );
        assert!(
            record.evidence[1].contains(
                "the first frame came 49.9 ms after the keys at the 95th percentile, above two refreshes, 33.3 ms"
            ),
            "{record:?}"
        );
    }

    /// A crossfade that runs half again as long as its duration fails by
    /// its length, and a change of three frames was not animated.
    #[test]
    fn a_motion_that_runs_long_or_was_not_animated_fails_by_its_length() {
        let mut long = Scripted::new(vec![trace(&[true; 19])]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut long);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            record.evidence[1].contains(
                "the motion ran 300.0 ms at the longest, above its 200.0 ms and two refreshes, 233.3 ms"
            ),
            "{record:?}"
        );
        let mut instant = Scripted::new(vec![trace(&[true; 3])]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut instant);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            record.evidence[1].contains(
                "the motion ran 33.3 ms at the shortest, under half its 200.0 ms: it was not animated"
            ),
            "{record:?}"
        );
    }

    /// A menu shown at once holds by its first frame alone -- the way
    /// back's frame makes the one frame a change the harness can judge,
    /// and is not the menu's; a run whose keys showed nothing fails the
    /// step, and a run whose screen was not at rest before the keys is
    /// counted, and said.
    #[test]
    fn a_menu_is_judged_by_its_first_frame_and_a_run_that_showed_nothing_fails() {
        let mut held = Scripted::new(vec![trace(&[true]), restless(&[true])]);
        let record = claimed(&[app(&[SHOWN])], 2, &mut held);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(measure(&record, "clocks-menu-restless-runs"), Some(1));
        assert_eq!(measure(&record, "clocks-menu-length-max"), Some(0));
        assert_eq!(measure(&record, "clocks-menu-duration"), None);
        let mut nothing = Scripted::new(vec![trace(&[true]), trace(&[false])]);
        let record = claimed(&[app(&[SHOWN])], 2, &mut nothing);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "clocks-menu-unanswered-runs"), Some(1));
        assert!(
            record.evidence[1].contains("first frames by run [16.6 -] ms"),
            "{record:?}"
        );
    }

    /// A crossfade whose keys drew nothing fails as unanswered, and has no
    /// length to be held to its duration.
    #[test]
    fn a_crossfade_that_drew_nothing_fails_unanswered_with_no_length() {
        let mut scripted = Scripted::new(vec![trace(&[false])]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(
            measure(&record, "clocks-one-to-two-unanswered-runs"),
            Some(1)
        );
        assert_eq!(measure(&record, "clocks-one-to-two-length-max"), None);
        assert!(
            record.evidence[1].contains("1 runs showed no new frame after the keys"),
            "{record:?}"
        );
    }

    /// Runs whose recording says nothing -- its stop not in it, no trigger
    /// marked, frames on two outputs, or no trace at all -- leave the step
    /// invalid, never failed.
    #[test]
    fn a_step_with_too_few_valid_runs_is_invalid() {
        let unstopped = without(&trace(&[true; 13]), "frametrace stop");
        let mut scripted = Scripted::new(vec![unstopped, trace(&[true; 13])]);
        let record = claimed(&[app(&[CROSSFADE])], 2, &mut scripted);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(measure(&record, "steps-invalid"), Some(1));
        assert!(
            record.evidence[1]
                .contains("too few runs valid: the recording's stop is not in the trace"),
            "{record:?}"
        );
        let untriggered = without(&trace(&[true; 13]), "frametrace trigger");
        let mut scripted = Scripted::new(vec![untriggered]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[1].contains("no trigger is marked in the trace"),
            "{record:?}"
        );
        let mut two = scene(&[true; 13]);
        two.frame(Scene::blank_us(20) - 4_000).flip_on(1, 20, 60);
        let mut scripted = Scripted::new(vec![two.text()]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(record.evidence[1].contains("both flipped"), "{record:?}");
        let mut unread = Scripted::new(vec!["no trace\n".to_owned()]);
        let record = claimed(&[app(&[SHOWN])], 1, &mut unread);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence[1].contains("run 1's trace does not read: "),
            "{record:?}"
        );
    }

    /// A trace whose blanks were lost gives no refresh period, by which
    /// every bound of a run is counted: such a run is invalid, never held
    /// by bounds it was not held to.
    #[test]
    fn a_run_whose_trace_gives_no_refresh_period_is_invalid() {
        let blind = without(&trace(&[true; 13]), "drm_vblank_event: ");
        let mut scripted = Scripted::new(vec![blind]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[1].contains(
                "too few runs valid: the trace holds no two blanks one after the other: no refresh period"
            ),
            "{record:?}"
        );
    }

    /// An app that is not on the machine leaves its steps unmet, and a
    /// claim of none but unmet steps unmet; an app that would not start
    /// leaves them invalid. Nothing is pressed for either.
    #[test]
    fn an_app_not_on_the_machine_is_unmet_and_one_that_would_not_start_invalid() {
        let mut absent = Scripted::new(Vec::new());
        absent.restart = || Err(apps::Error::NoSession);
        let record = claimed(&[app(&[CROSSFADE, SHOWN])], 1, &mut absent);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(measure(&record, "steps-unmet"), Some(2));
        assert!(!absent.asked.iter().any(|asked| asked.starts_with("key ")));
        assert_eq!(
            record.evidence[1],
            "clocks one-to-two (content): unmet: de.ts13.atomos.Clocks was not started anew: no compositor runs in a person's session"
        );
        let mut failing = Scripted::new(Vec::new());
        failing.restart = || {
            Err(apps::Error::Manager(manager::Error::Job {
                unit: "app-de.ts13.atomos.Clocks.service".to_owned(),
                result: "failed".to_owned(),
            }))
        };
        let record = claimed(&[app(&[SHOWN])], 1, &mut failing);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    }

    /// The person's own manager is asked where a compositor runs: none,
    /// no session; one whose manager does not answer, unreached.
    #[test]
    fn the_person_s_manager_is_asked_where_a_compositor_runs() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let mut manager = Manager::of(&machine);
        assert!(matches!(
            manager.restart("de.ts13.atomos.Clocks"),
            Err(apps::Error::NoSession)
        ));
        std::fs::create_dir_all(machine.path("/proc/4229")).expect("laid out");
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/4229/exe")).expect("linked");
        std::fs::write(
            machine.path("/proc/4229/cgroup"),
            "0::/user.slice/user-40907.slice/session-2.scope\n",
        )
        .expect("written");
        assert!(matches!(
            manager.restart("de.ts13.atomos.Clocks"),
            Err(apps::Error::Manager(manager::Error::Unreached { .. }))
        ));
    }

    /// A key refused half-way through a chord: the keys of the chord it
    /// held are let go, the way back is still pressed, the run's recording
    /// still read, and the step is invalid; a key's release refused is
    /// said the same way, its chord's other keys still let go.
    #[test]
    fn a_key_refused_lets_its_chord_go_and_leaves_the_step_invalid() {
        let mut scripted = Scripted::new(vec![trace(&[true; 13])]);
        scripted.refused = Some(2);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(
            record.evidence[1],
            "clocks one-to-two (content): invalid: run 1 was not driven and recorded: no device is attached"
        );
        let from_record: Vec<String> = scripted
            .asked
            .iter()
            .skip_while(|asked| *asked != "record")
            .cloned()
            .collect();
        assert_eq!(
            from_record[..5],
            [
                "record".to_owned(),
                format!("key {KEY_LEFT_ALT} true"),
                format!("key {KEY_1} true"),
                format!("key {KEY_LEFT_ALT} false"),
                "mark Input(Key)".to_owned(),
            ]
        );
        assert!(from_record.contains(&"recorded".to_owned()));
        let mut release = Scripted::new(vec![trace(&[true; 13])]);
        release.refused = Some(3);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut release);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            release.asked.contains(&format!("key {KEY_LEFT_ALT} false")),
            "{:?}",
            release.asked
        );
    }

    /// No compositor reads the keyboard: unmet, and nothing restarted; a
    /// keyboard that could not be made at all leaves the claim invalid, as
    /// does one not taken away.
    #[test]
    fn a_keyboard_not_read_is_unmet_and_one_not_made_or_taken_away_invalid() {
        let mut unread = Scripted::new(Vec::new());
        unread.attach = || {
            Err(injection::Error::Unread {
                node: "/dev/input/event18".to_owned(),
                bound: injection::ATTACHING,
            })
        };
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut unread);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(unread.asked, ["attach"]);
        assert!(
            record.evidence[0].starts_with("the virtual keyboard was not attached"),
            "{record:?}"
        );
        let mut unmade = Scripted::new(Vec::new());
        unmade.attach = || Err(injection::Error::Detached);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut unmade);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        let mut kept = Scripted::new(vec![trace(&[true; 13])]);
        kept.refuse_detach = true;
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut kept);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(
            record.evidence[1],
            "the virtual keyboard was not taken away: no device is attached"
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert_eq!(run(&machine, &Settings::default()).verdict, Verdict::Unmet);
    }

    /// A run recorded from the blank 0 on: its trigger marked at the blank
    /// `trigger`, a new frame at each blank `frames` names, committed 4 ms
    /// before it, the way back marked at the blank `back` and its own frame
    /// a blank later.
    fn played(trigger: u32, frames: &[u32], back: u32) -> String {
        let mut scene = Scene::new();
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        scene.mark(
            Scene::blank_us(trigger) + 100,
            "frametrace trigger clocks-one-to-two",
        );
        for index in 0..back + 13 {
            scene.blank(index, 50);
        }
        for &index in frames {
            scene.frame(Scene::blank_us(index) - 4_000).flip(index, 60);
        }
        scene.mark(Scene::blank_us(back), "frametrace input key");
        scene
            .frame(Scene::blank_us(back + 1) - 4_000)
            .flip(back + 1, 60);
        scene.mark(Scene::blank_us(back + 13), "frametrace stop");
        scene.text()
    }

    /// The blanks from `from` to `to`, both counted.
    fn blanks(from: u32, to: u32) -> Vec<u32> {
        (from..=to).collect()
    }

    /// A text cursor blinking as GTK blinks it -- fades of 18 refreshes
    /// every 36 -- before the keys and after the motion, apart from it:
    /// the fades are not the motion's, which is judged whole and holds.
    #[test]
    fn a_text_cursor_s_fades_before_and_after_a_motion_are_not_its_own() {
        let mut frames = blanks(14, 31);
        frames.extend(blanks(50, 67));
        frames.extend(blanks(71, 83));
        frames.extend(blanks(86, 103));
        frames.extend(blanks(122, 139));
        let mut scripted = Scripted::new(vec![played(70, &frames, 150)]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(
            measure(&record, "clocks-one-to-two-length-max"),
            Some(200_004_000)
        );
        assert_eq!(measure(&record, "clocks-one-to-two-blinked-runs"), Some(0));
        assert_eq!(measure(&record, "clocks-one-to-two-restless-runs"), Some(1));
    }

    /// A fade that joins the motion before its duration has passed hides
    /// where the motion ended: the run's first frame is judged, its length
    /// is not, and that is said. A step left no length by the fades is not
    /// judged; with another run judged whole, it is judged by that one.
    #[test]
    fn a_fade_inside_a_motion_leaves_its_length_unjudged_and_said() {
        let mut frames = blanks(10, 27);
        frames.extend(blanks(46, 63));
        frames.extend(blanks(71, 99));
        frames.extend(blanks(118, 135));
        let joined = played(70, &frames, 150);
        let mut alone = Scripted::new(vec![joined.clone()]);
        let record = claimed(&[app(&[CROSSFADE])], 1, &mut alone);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(measure(&record, "clocks-one-to-two-blinked-runs"), Some(1));
        assert!(
            record.evidence[1].ends_with(
                "a text cursor's fades left 1 runs judged in part: run 1: its motion reached a text cursor's fade 166.7 ms after its first frame; not judged: the text cursor's fades covered what the step is judged by"
            ),
            "{record:?}"
        );
        let mut beside = Scripted::new(vec![joined, trace(&[true; 13])]);
        let record = claimed(&[app(&[CROSSFADE])], 2, &mut beside);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(measure(&record, "clocks-one-to-two-blinked-runs"), Some(1));
        assert!(
            record.evidence[1].contains("lengths by run [- 200.0] ms"),
            "{record:?}"
        );
    }

    /// A menu whose only new frame after the keys lies in a fade has no
    /// first frame judged -- the fade's could stand for it -- and a step
    /// left no first frame is not judged, rather than held or failed.
    #[test]
    fn a_first_frame_in_a_fade_is_not_judged() {
        let mut frames = blanks(10, 27);
        frames.extend(blanks(46, 63));
        frames.extend(blanks(82, 99));
        let mut scripted = Scripted::new(vec![played(78, &frames, 110)]);
        let record = claimed(&[app(&[SHOWN])], 1, &mut scripted);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[1]
                .contains("run 1: its first new frame lies in a text cursor's fade; not judged"),
            "{record:?}"
        );
        assert_eq!(measure(&record, "clocks-menu-unanswered-runs"), Some(0));
    }

    /// The table: every app's identifier names a unit of the desktop's, its
    /// steps' names are kebab case and its own once, every step starts with
    /// a key, and each kind's duration is decision 0257's -- the one
    /// duration `atomos-motion`'s, a dialog's libadwaita's.
    #[test]
    fn the_table_names_each_step_once_and_its_keys_are_every_chord_s() {
        for app in APPS {
            assert!(app.identifier.starts_with("de.ts13.atomos."), "{app:?}");
            let mut names: Vec<&str> = app.steps.iter().map(|step| step.name).collect();
            assert!(
                names.iter().all(|name| name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-')),
                "{names:?}"
            );
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), app.steps.len(), "{app:?}");
            assert!(app.steps.iter().all(|step| !step.trigger.is_empty()));
        }
        let kinds = [
            Kind::Content,
            Kind::Reload,
            Kind::Disclosure,
            Kind::DialogOpened,
            Kind::DialogClosed,
            Kind::Shown,
        ];
        assert_eq!(
            kinds.map(Kind::word),
            [
                "content",
                "reload",
                "disclosure",
                "dialog-opened",
                "dialog-closed",
                "shown"
            ]
        );
        assert_eq!(
            kinds.map(|kind| kind.duration().map(|duration| duration.as_millis())),
            [Some(200), Some(200), Some(250), Some(332), Some(126), None]
        );
        assert_eq!(
            Kind::Content.duration(),
            Some(Duration::from_millis(u64::from(
                atomos_motion::MILLISECONDS
            )))
        );
        // Every app of the desktop with a `.desktop` file is in the table,
        // by its identifier.
        let mut identifiers: Vec<&str> = APPS.iter().map(|app| app.identifier).collect();
        identifiers.sort_unstable();
        assert_eq!(
            identifiers,
            [
                "de.ts13.atomos.ArchiveManager",
                "de.ts13.atomos.Calculator",
                "de.ts13.atomos.Camera",
                "de.ts13.atomos.Clocks",
                "de.ts13.atomos.Console",
                "de.ts13.atomos.DocumentScanner",
                "de.ts13.atomos.Files",
                "de.ts13.atomos.SoundRecorder",
                "de.ts13.atomos.SystemMonitor",
                "de.ts13.atomos.SystemSettings",
                "de.ts13.atomos.TextEditor",
                "de.ts13.atomos.Weather",
            ]
        );
    }

    /// Every key a step presses -- before it, as its trigger, on the way
    /// back -- is a key of the harness's keyboard, so that none is refused
    /// or reaches the session as another.
    #[test]
    fn every_key_a_step_presses_is_one_of_the_keyboard_s() {
        let keyboard = crate::input::keyboard_description().keys;
        let mut pressed = 0;
        for step in APPS.iter().flat_map(|app| app.steps) {
            for chord in step.before.iter().chain(step.trigger).chain(step.after) {
                for code in *chord {
                    assert!(keyboard.contains(code), "{step:?}: {code}");
                    pressed += 1;
                }
            }
        }
        assert!(pressed > 0);
    }
}
