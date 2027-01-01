// SPDX-License-Identifier: Apache-2.0

//! A click on the dock right after Super (the owner, 2026-12-29: a delay or
//! a loss at the first overview "darf auf gar keinen Fall sein"; a guest's
//! dock click half a second after Super opened nothing, laptopappstarts'
//! run 5): it opens its app at every moment of the opening -- the
//! overview's passage under way, the pointer moved there or resting there
//! since before Super, half a second after it, and as the overview's
//! component starts, its first picture awaited; and, Super held as a person
//! holds it, 120 and 300 ms after it over a full-size window (the clarity
//! round 69's SP69-11: such clicks were lost on cut 4, their presses before
//! any frame of the opening). Whether a press here comes before the
//! passage's first frame the claim does not know: the compositor's tests
//! hold that case by construction (tests/shell/ready.rs). That a press is
//! handed on once and to nothing else is the compositor's own property
//! there too: a second start of an app already starting is one job to its
//! service manager, which no journal line here could tell apart. The
//! machine and the journal's readers are [`super`]'s.

use std::path::Path;

use atomos_frametrace::suites::first_presented;
use atomos_hardware_harness::claims::at_once::Way;
use atomos_hardware_harness::record::Verdict;
use atomos_journal::message::compositor::COMPOSITOR_WINDOW_FIRST_PRESENTED;
use atomos_testkit::qemu::Machine;
use atomos_testkit::screen::{self, AfterSuper, Picture};
use atomos_testkit::timeout::Timeout;

use super::super::desktop::{PARKED, SCREEN, every_app_stopped, first_screen_that, settled};
use super::super::desktop_apps::{focused_by_the_person, opened};
use super::super::gestures::the_harness_said;
use super::first_overview::{DASH, opening_said, overview_held_ready_anew, overview_started_anew};
use super::{READ, found_in_the_followed_journal, machine_now};

/// The app the clicks open: the first of the dock's items, which holds
/// every app the shell shows in the desktop's one order of names
/// (`atomos_shell_model::dock::items`), Archive Manager the first of the
/// kit's.
const CLICKED_APP: &str = "de.ts13.atomos.ArchiveManager";

/// The row of the dock's tiles' middles on the desktop machine's 1280 x 800
/// screen at scale 1, within their icons: 65 logical pixels above its
/// bottom -- the dock's margin of 12 and padding of 12, half a tile of 83,
/// its icon of 64 as the shell's rule draws it there and the 19 beside it
/// (the shell's `style.css`; `atomos_shell_model::overview::dash_icon_size`,
/// M22.758).
const ICONS_ROW: usize = 735;

/// How far right of the dock's left edge the first icon's centre lies: the
/// dock's padding of 10 beside its items, and half an item's 80 pixels --
/// its icon of 64, its tile's padding of 6 and its margin of 2 each side.
const FIRST_ICON_IN: usize = 10 + 40;

/// Where the pointer is as Super is pressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pointer {
    /// Away from the dock, at the screen's centre: moved onto the item
    /// when the click comes.
    Moved,
    /// On the item since before Super, over the desktop then: clicked
    /// there without a motion.
    Resting,
}

/// The overview's component as Super is pressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Component {
    /// Held ready since its start, opened before.
    Opened,
    /// Started anew and held ready, never opened: its first overview.
    First,
    /// Started anew, its first picture not drawn yet: the opening awaits
    /// it.
    Starting,
}

/// What lies beneath the dock's item on the desktop as Super is pressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Beneath {
    /// The background alone: every app stopped.
    Background,
    /// A full-size window: [`BENEATH_APP`]'s, maximised, as a person works
    /// with one (the clarity round 69's SP69-11: on cut 4 a click over one
    /// 120 and 300 ms after Super was lost, the window beneath came to the
    /// top).
    Window,
}

/// The app whose window lies beneath the dock's item in the rounds of
/// [`Beneath::Window`]: another than [`CLICKED_APP`], whose window the
/// click is to show.
const BENEATH_APP: &str = "de.ts13.atomos.TextEditor";

/// One click of the claim.
#[derive(Debug, Clone, Copy)]
struct Moment {
    /// The overview's component as Super is pressed.
    component: Component,
    /// Where the pointer is.
    pointer: Pointer,
    /// What lies beneath the item on the desktop.
    beneath: Beneath,
    /// How long Super is held, and when the button is pressed after it.
    after: AfterSuper,
}

/// The clicks of [`a_dock_click_right_after_super_opens_its_app`]: at
/// once -- within the overview's passage of 200 ms -- and half a second
/// after Super, in a later overview, a first one, and one whose component
/// is still starting; the pointer moved onto the item, or resting there
/// since before Super; the background beneath the item. And, Super held
/// as a person holds it, 120 and 300 ms after its press in a later
/// overview, a full-size window beneath the item: the pointer moved there,
/// and resting there at 120 ms.
const ROUNDS: [Moment; 10] = [
    Moment {
        component: Component::Opened,
        pointer: Pointer::Moved,
        beneath: Beneath::Background,
        after: AfterSuper::AtOnce,
    },
    Moment {
        component: Component::Opened,
        pointer: Pointer::Moved,
        beneath: Beneath::Background,
        after: AfterSuper::HalfASecond,
    },
    Moment {
        component: Component::Opened,
        pointer: Pointer::Resting,
        beneath: Beneath::Background,
        after: AfterSuper::AtOnce,
    },
    Moment {
        component: Component::First,
        pointer: Pointer::Moved,
        beneath: Beneath::Background,
        after: AfterSuper::AtOnce,
    },
    Moment {
        component: Component::First,
        pointer: Pointer::Resting,
        beneath: Beneath::Background,
        after: AfterSuper::HalfASecond,
    },
    Moment {
        component: Component::Starting,
        pointer: Pointer::Moved,
        beneath: Beneath::Background,
        after: AfterSuper::AtOnce,
    },
    Moment {
        component: Component::Starting,
        pointer: Pointer::Resting,
        beneath: Beneath::Background,
        after: AfterSuper::AtOnce,
    },
    Moment {
        component: Component::Opened,
        pointer: Pointer::Moved,
        beneath: Beneath::Window,
        after: AfterSuper::HeldThenQuick,
    },
    Moment {
        component: Component::Opened,
        pointer: Pointer::Moved,
        beneath: Beneath::Window,
        after: AfterSuper::HeldThenLater,
    },
    Moment {
        component: Component::Opened,
        pointer: Pointer::Resting,
        beneath: Beneath::Window,
        after: AfterSuper::HeldThenQuick,
    },
];

/// The first icon's centre on `overview`, a screen of the overview open:
/// the dock's left edge, its first pixel of [`DASH`] on [`ICONS_ROW`], and
/// [`FIRST_ICON_IN`] right of it.
fn first_icon(overview: &Picture) -> (u32, u32) {
    let row = overview
        .pixels
        .chunks(overview.width)
        .nth(ICONS_ROW)
        .unwrap_or_else(|| panic!("the screen has no row {ICONS_ROW}"));
    let left = row
        .iter()
        .position(|pixel| {
            pixel
                .iter()
                .zip(DASH)
                .all(|(is, dash)| is.abs_diff(dash) <= 2)
        })
        .unwrap_or_else(|| panic!("no dock on the row {ICONS_ROW} of the overview"));
    let x = u32::try_from(left + FIRST_ICON_IN).unwrap_or(u32::MAX);
    (x, u32::try_from(ICONS_ROW).unwrap_or(u32::MAX))
}

/// Where the first icon of the dock is: the overview opened once by Super,
/// its first screen that shows the dock read, and left by Escape.
fn the_first_icon(machine: &Machine) -> (u32, u32) {
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let overview = first_screen_that(machine, "the overview's dock shown", |picture| {
        picture.share_of(DASH, 2) > 0.02
    });
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    first_icon(&overview)
}

/// Super pressed and let go, and the dock's item at `item` clicked as
/// `round` says, over QEMU's monitor, at the pace
/// [`screen::click_after_super`] keeps.
fn clicked(machine: &Machine, item: (u32, u32), round: Moment) {
    let mut qmp = machine.monitor().expect("QMP");
    let from = match round.pointer {
        Pointer::Resting => item,
        Pointer::Moved => (SCREEN.0 / 2, SCREEN.1 / 2),
    };
    screen::click_after_super(&mut qmp, (from, item), SCREEN, round.after)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// [`BENEATH_APP`]'s window over the background, maximised, the screen
/// still: the app opened as a launcher opens it ([`opened`]), its window
/// given the focus as a person gives it ([`focused_by_the_person`]) once
/// it shows, and maximised by Super and Up once it is still -- a press
/// while it is still coming up goes to no window (the scripts' claim, run
/// qemu6 of 2026-12-27).
fn a_full_size_window_beneath(machine: &Machine, port: u16, key: &Path) {
    let before = settled(machine, "the background, before the window beneath");
    opened(port, key, &[BENEATH_APP]);
    let _ = first_screen_that(machine, "the window beneath shown", |picture| {
        picture != &before
    });
    focused_by_the_person(machine, port, key, BENEATH_APP);
    let shown = settled(machine, "the window beneath, still");
    machine
        .press_together(&["meta_l", "up"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = first_screen_that(machine, "the window beneath maximised", |picture| {
        picture != &shown
    });
    let _ = settled(machine, "the window beneath, maximised");
}

/// Escape pressed and let go.
fn escaped(machine: &Machine) {
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Whether the app's unit started within an answer's bound since
/// `pressed`, on the machine's clock, as its service manager says as the
/// start begins (systemd's `SD_MESSAGE_UNIT_STARTING`).
fn started_since(port: u16, root: &Path, unit: &str, pressed: f64) -> bool {
    let selection = format!(
        "MESSAGE_ID={} USER_UNIT={unit}",
        atomos_journal::message::id(&atomos_catalogue::journal::systemd::UNIT_STARTING)
    );
    found_in_the_followed_journal(
        port,
        root,
        (
            &format!(
                "journalctl -q --no-pager -b -o short-unix --since=@{pressed:.6} --follow \
                 {selection}"
            ),
            Timeout::Answer.duration(),
        ),
        |line| line.split_whitespace().next()?.parse::<f64>().ok(),
    )
    .is_ok()
}

/// Whether a window of [`CLICKED_APP`] was first presented within a
/// start's bound since `pressed`, on the machine's clock, as the
/// compositor says ([`COMPOSITOR_WINDOW_FIRST_PRESENTED`]): the app came
/// up, its activation answered -- an app answers the shell before its
/// first frame is drawn -- and the person sees its window.
fn presented_since(port: u16, root: &Path, pressed: f64) -> bool {
    found_in_the_followed_journal(
        port,
        root,
        (
            &format!(
                "journalctl -q --no-pager -b -o short-unix --since=@{pressed:.6} --follow \
                 MESSAGE_ID={}",
                atomos_journal::message::id(&COMPOSITOR_WINDOW_FIRST_PRESENTED)
            ),
            Timeout::Start.duration(),
        ),
        |line| {
            first_presented(line)
                .filter(|presented| presented.application == CLICKED_APP)
                .and(line.split_whitespace().next()?.parse::<f64>().ok())
        },
    )
    .is_ok()
}

/// Verifies: R21.7, M22.751, M22.830. Technique: scenario. Oracle:
/// observation -- the app's unit started and its window shown, and the
/// compositor's word of each opening.
///
/// A click on the dock right after Super opens its app (the coordinator's
/// brief firstoverviewclick, 2026-12-29: a press made on what the person
/// sees goes to what they see; the brief dockclickearly: and never to the
/// window the desktop still shows beneath it): each of [`ROUNDS`] with
/// every app stopped first, the screen the background alone or
/// [`BENEATH_APP`]'s window over it, maximised
/// ([`a_full_size_window_beneath`]); Super and the click sent as
/// [`clicked`] sends them, Archive Manager's unit started since the press
/// ([`started_since`]) and its window shown ([`presented_since`]). Every
/// round runs; the claim is judged after the last, each round's outcome
/// said. The pointer is parked as it ends, where the steps after it expect
/// it.
pub(crate) fn a_dock_click_right_after_super_opens_its_app(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let _ = every_app_stopped(machine, port, key);
    let item = the_first_icon(machine);
    let unit = atomos_app_id::app_unit(CLICKED_APP);
    let mut missed = Vec::new();
    for (number, round) in (1..).zip(ROUNDS) {
        let _ = every_app_stopped(machine, port, key);
        match round.component {
            Component::Opened => {}
            Component::First => overview_held_ready_anew(port, root),
            Component::Starting => {
                let _ = overview_started_anew(port, root);
            }
        }
        if round.beneath == Beneath::Window {
            a_full_size_window_beneath(machine, port, key);
        }
        let what = format!("round {number}, {round:?}");
        let pressed = machine_now(port, root);
        clicked(machine, item, round);
        let starts = started_since(port, root, &unit, pressed);
        let said = opening_said(port, root, (pressed, &what));
        // The app's start done -- its window shown, and the overview left
        // as it opens, its dock gone -- before the next round stops it: an
        // app stopped while the shell still waits for its activation is
        // said not launched, and keeps the overview open (the first run of
        // this claim, round 4: an app slow to come up after the
        // component's start). The screen alone does not tell it: a click
        // at once finds the overview still coming, its dock not drawn yet
        // (the desktop session's run of 2026-12-30 on build12, round 4:
        // the dock's absence read as the overview left, the app stopped
        // 1.3 s after its start, unanswered).
        let shown = starts && presented_since(port, root, pressed);
        if shown {
            let _ = first_screen_that(machine, "the overview left for the app", |picture| {
                picture.share_of(DASH, 2) < 0.005
            });
        }
        println!(
            "{READ} {what}: {said}; {CLICKED_APP} started: {starts}, its window shown: {shown}"
        );
        if !shown {
            let how = if starts {
                "started, its window not shown"
            } else {
                "not started"
            };
            missed.push(format!("{what}: {said}; {how}"));
            // A click that opened nothing left the overview open: Escape,
            // its search empty, leaves it, so that the next round's Super
            // opens it again rather than closing it.
            escaped(machine);
        }
    }
    // The pointer back where it rests between steps, off every window a
    // later step draws and compares: the clicks left it on the dock (the
    // desktop session's run of 2026-12-30: the Settings' Sound page drawn
    // with it over the window, 317 pixels unlike its reference).
    screen::point(&mut machine.monitor().expect("QMP"), PARKED, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = every_app_stopped(machine, port, key);
    assert!(
        missed.is_empty(),
        "a click on the dock at {item:?} right after Super did not open {CLICKED_APP}:\n{}",
        missed.join("\n")
    );
}

/// Verifies: R21.7, M22.751. Technique: scenario. Oracle: the hardware
/// harness's own verdicts.
///
/// The hardware harness's claims of the overview used at once, run on the
/// machine as QA runs them on the laptop (decision 0263; the review of
/// 2026-12-30, finding 4): `typed-at-once` -- Super, "files" at a fast
/// typist's pace and Return -- and `clicked-at-once` -- Super, and Files'
/// item of the dock clicked a stroke after it --, each in a first
/// overview, its component started anew and held ready, every app stopped
/// first. Each holds: Files' own window came, and, typed, the search held
/// every letter -- nothing typed or clicked is lost; each record is said.
/// Both run; the claim is judged after the second. The pointer is parked
/// as it ends.
///
/// What this cannot show: the fault the hold mends. Here the opening's
/// first frame reads the component's picture before the harness's next
/// key or press arrives, and the virtual GPU traces no vertical blank, so
/// the first frame after Super is not timed; with the hold and the reading
/// at rest taken out, both claims stayed held on this machine (the breaker
/// run of 2026-12-30). The hold is proven where a picture's arrival is held
/// back by hand: the compositor's shell tests (`tests/shell/ready.rs`), a
/// client that draws late, which go red with the hold taken out.
pub(crate) fn the_harness_s_claims_of_the_overview_at_once_hold(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let mut unheld = Vec::new();
    for way in [Way::Typed, Way::Clicked] {
        let _ = every_app_stopped(machine, port, key);
        overview_held_ready_anew(port, root);
        let record = the_harness_said(port, root, way.word());
        println!("{READ} {}: {:?}", way.word(), record.verdict);
        if record.verdict != Verdict::Held {
            unheld.push(format!(
                "{}: {:?}, {:?}",
                way.word(),
                record.verdict,
                record.evidence
            ));
        }
    }
    // The pointer back where it rests between steps. The harness's own
    // device moved it last, so QEMU's tablet still stands where the step
    // before parked it: moved there again, the kernel passes no motion of
    // an axis that did not change (the session run of 2026-12-30: the
    // pointer left on Files' dock item, drawn over the Settings' Sound
    // page, 317 pixels unlike its reference). Through the centre first,
    // over one connection to the monitor, closed before the screen is
    // read: QEMU greets one client at a time (the desktop session's run
    // of 2026-12-30 on build15: the next screen's QMP never greeted).
    {
        let mut qmp = machine.monitor().expect("QMP");
        for place in [(SCREEN.0 / 2, SCREEN.1 / 2), PARKED] {
            screen::point(&mut qmp, place, SCREEN)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
    }
    let _ = every_app_stopped(machine, port, key);
    assert!(
        unheld.is_empty(),
        "the harness's claims of the overview used at once did not hold:\n{}",
        unheld.join("\n")
    );
}
