// SPDX-License-Identifier: Apache-2.0

//! The activities overview and the window switcher on the desktop machine
//! (roadmap M22.152): Super opens the overview, the pointer lifts a window
//! in it, Escape leaves it, Return in its search opens the first result
//! shown; Alt held, Tab steps through the applications
//! and the shell's switcher list shows while Alt is, and letting Alt go
//! raises and focuses the one chosen -- each switch proven by the screen it
//! leaves.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_palette::{BACKDROP, BACKGROUND};
use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::{Machine, plain};
use atomos_testkit_machines::screen::{Button, Picture, Region};

use super::booted::tail;
use super::desktop::{
    BAR_HEIGHT, PARKED, SCREEN, SLACK, app_units, as_ada, below_the_bar, differ_where,
    every_app_stopped, first_screen_that, kept_picture, look_at, quoted, settled, timeless,
    two_apps_arranged,
};
use super::desktop_shell::first_overview::DASH;
use super::desktop_shell::{machine_now, said_in_the_journal_of};
use super::frames::each_frame_s_record_while;

/// How many of the screen's leftmost columns [`left_edge`] holds.
const EDGE_COLUMNS: usize = 64;

/// The screen's left edge beneath the top bar, its [`EDGE_COLUMNS`]
/// leftmost columns from the first row below the bar to the screen's last:
/// where the overview wholly open draws its own colour round the workspace
/// it shows scaled, and the desktop its background. The bar draws one row
/// more than [`BAR_HEIGHT`], the row below it black across the whole width
/// on every reference picture of the desktop and on the open overview's:
/// its 2.2em at 11 pt Cantarell come to 32.3 pixels, drawn as 33 rows. No
/// window lies at the edge, whichever lies in front: the compositor centres
/// a new window in the work area and cascades each next one down and to
/// the right of it (`atomos-compositor`'s `desktop/place.rs`, as Mutter's
/// `place.c`), and the widest window of the kit, the System Settings',
/// leaves 136 columns of the background to its left at 1280x800 -- each
/// app's reference picture, held so by the tests below. That holds for
/// windows at the size their apps open at, as in a session whose person
/// maximised none, and with the pointer elsewhere, which the claims park at
/// [`PARKED`]. So the edge tells the overview from the desktop where a
/// share of the whole screen cannot: the overview's colour, `#222226`, is
/// libadwaita's dark window background as well, in which every app draws
/// its window under the dark style -- the Camera's, which drew it always,
/// in the screen a run kept -- and the order the session's windows lie in
/// is the order their apps first drew, which differs from boot to boot.
fn left_edge() -> Region {
    Region {
        left: 0,
        top: BAR_HEIGHT + 1,
        right: EDGE_COLUMNS - 1,
        bottom: usize::try_from(SCREEN.1).map_or(usize::MAX, |rows| rows.saturating_sub(1)),
    }
}

/// How far a channel of the [`left_edge`] may be from the colour it is
/// judged by. Both colours there are fills the compositor draws, the same
/// on every VM, and they differ by 11 in blue: the overview's colour, laid
/// over the background as opaque as its passage is far, comes within 2 of
/// itself past four fifths of the passage open, and leaves the background
/// within 2 of its own below one fifth of it on the way back.
const EDGE_SLACK: u8 = 2;

/// Whether the screen's [`left_edge`] is `colour` in every pixel, give or
/// take [`EDGE_SLACK`].
fn edge_wholly(screen: &Picture, colour: [u8; 3]) -> bool {
    screen.part(left_edge()).share_of(colour, EDGE_SLACK) >= 1.0
}

/// Whether `screen` shows the overview open: its [`left_edge`] the
/// overview's own colour throughout, as it is from four fifths of the
/// passage open, the workspace shrunk away from the edge, and at rest.
pub(crate) fn overview_open(screen: &Picture) -> bool {
    edge_wholly(screen, BACKDROP)
}

/// What [`overview_open`] judges, for a wait's or an assertion's words: a
/// red run says what was looked at, never the screen's commonest colour.
pub(crate) fn overview_open_criterion() -> String {
    format!(
        "the overview open: the screen's left edge, {}, wholly its colour {}",
        left_edge(),
        hex(BACKDROP)
    )
}

/// Whether `screen` shows the desktop, the overview left or never opened:
/// its [`left_edge`] the desktop's background throughout, as it is from
/// four fifths of the passage back, and at rest.
pub(crate) fn desktop_shown(screen: &Picture) -> bool {
    edge_wholly(screen, BACKGROUND)
}

/// What [`desktop_shown`] judges, in the words [`overview_open_criterion`]
/// gives its own.
pub(crate) fn desktop_shown_criterion() -> String {
    format!(
        "the desktop shown, the overview left: the screen's left edge, {}, wholly the \
         background {}",
        left_edge(),
        hex(BACKGROUND)
    )
}

/// `colour` as CSS writes it, `#rrggbb`.
fn hex([red, green, blue]: [u8; 3]) -> String {
    format!("#{red:02x}{green:02x}{blue:02x}")
}

/// The longest the overview may take from Super to resting wholly open on
/// a build VM's software rasteriser, its passage of 200 ms drawn at the
/// two or three frames that rasteriser manages in that time. It bounds the
/// time to rest; it does not reproduce the stall the passage had before
/// block shellpolish (porting record D-34), which the window test
/// `the_overview_s_passage_runs_to_its_end_with_nothing_else_to_wake_the_session`
/// shows: here other clients' commits may wake the compositor as well.
const OVERVIEW_WITHIN: Duration = Duration::from_secs(5);

/// The least share of the screen a window lifted under the pointer takes
/// from the workspace's background round it: grown by 5 pixels each side
/// at its longer side, a slot of some 360 by 300 pixels covers about 6,000
/// pixels more of the 1,024,000 at 1280x800, where its close button alone,
/// three quarters of its disc of 38 pixels outside the window's corner,
/// covers about 850.
const LIFTED_SHARE: f64 = 0.002;

/// The screen, taken as often as QEMU answers, from `since` until it shows
/// what `done` looks for or `within` passed: answers each picture's time
/// after `since` with the share of it changed from `from`, and whether it
/// got there.
pub(super) fn watched(
    machine: &Machine,
    from: &Picture,
    since: Instant,
    within: Duration,
    done: impl Fn(&Picture) -> bool,
) -> (Vec<(Duration, f64)>, bool) {
    let mut taken = Vec::new();
    while since.elapsed() < within {
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
        taken.push((since.elapsed(), changed_share(&now, from)));
        if done(&now) {
            return (taken, true);
        }
    }
    (taken, false)
}

/// Each picture of [`watched`] as its time in milliseconds and the share
/// of the screen changed, for the test's output: the passage's first
/// frame, its course and its end as the monitor saw them.
pub(super) fn course(taken: &[(Duration, f64)]) -> String {
    taken
        .iter()
        .map(|(at, share)| format!("{}ms:{share:.3}", at.as_millis()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The activities overview and the window switcher as a person meets them,
/// on two windows of the claim's own: it arranges them first
/// ([`two_apps_arranged`], held to its reference picture), so that they are
/// on the screen, as the overview's places and the pointer's are measured
/// for, whatever the claims before it left open. Super alone opens the
/// overview, which comes to rest wholly open with no other input to drive
/// it (the owner's "nothing happens, then the overview appears",
/// 2026-12-22); the pointer on a window highlights it: it grows, with no
/// outline (the owner, 2026-12-23 07:42); Escape leaves; Super, "power" and
/// Return open the System Settings, the search's first result where no app
/// is found, closed again ([`a_provider_s_result_opened_by_return`]); Alt
/// held, Tab steps through the applications and letting Alt go raises and
/// focuses the one chosen ([`the_switcher`]). Switched back and the pointer
/// returned, the screen is the one it found.
///
/// The monitor's pictures are taken some 40 ms apart and the key's press
/// is QEMU's `sendkey`, held 100 ms before it is let go, which opens the
/// overview: the course printed shows when the passage began and ended as
/// the monitor saw it, not each frame -- frame timing is the window tests'
/// and M22.31's.
///
/// Each frame's record is said meanwhile, the session's compositor asked
/// for them at its start, and read back as the laptop's prepared run does
/// (roadmap M22.401, [`each_frame_s_record_while`]), `root` the key root
/// logs in by.
pub(crate) fn the_overview_and_the_switcher(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    each_frame_s_record_while(port, root, || {
        overview_and_switcher(machine, port, key);
    });
}

/// [`the_overview_and_the_switcher`]'s pictures.
fn overview_and_switcher(machine: &Machine, port: u16, key: &Path) {
    let desktop = two_apps_arranged(machine, port, key);
    assert!(
        desktop_shown(&desktop),
        "the arranged desktop is not {}",
        desktop_shown_criterion()
    );
    let pressed = Instant::now();
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (taken, open) = watched(machine, &desktop, pressed, OVERVIEW_WITHIN, overview_open);
    println!(
        "the overview, Super pressed to wholly open, each picture: {}",
        course(&taken)
    );
    assert!(
        open,
        "{} was not seen within {OVERVIEW_WITHIN:?}\n{}",
        overview_open_criterion(),
        tail(&plain(&machine.said()))
    );
    let overview = settled(machine, "the overview");
    assert!(
        overview_open(&overview),
        "the overview did not stay open: {}",
        overview_open_criterion()
    );
    // The pointer on the left half of the workspace: on the first window,
    // which lifts -- grows by 5 pixels each side at its longer side -- with
    // its close button on its top right corner, and no outline.
    atomos_testkit_machines::screen::point(
        &mut machine.monitor().expect("QMP"),
        (358, 400),
        SCREEN,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let highlighted = settled(machine, "the window under the pointer");
    let (unlit, lit) = (
        overview.share_of(BACKGROUND, 2),
        highlighted.share_of(BACKGROUND, 2),
    );
    println!(
        "the workspace's background: {unlit:.4} of the overview, {lit:.4} with a window \
         highlighted"
    );
    assert!(
        unlit - lit > LIFTED_SHARE,
        "no window grew under the pointer: {unlit} of the screen the workspace's background \
         before, {lit} after"
    );
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let left = settled(machine, "the overview left");
    assert!(
        desktop_shown(&left),
        "the overview was not left: {}",
        desktop_shown_criterion()
    );
    a_provider_s_result_opened_by_return(machine, port, key, &left);
    the_switcher(machine, &left);
    // The pointer back where [`two_apps_arranged`] left it: the screen is
    // the one the claim arranged, for the overview and the switcher leave
    // nothing behind them.
    atomos_testkit_machines::screen::point(&mut machine.monitor().expect("QMP"), PARKED, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let found = settled(machine, "the pointer back");
    assert_eq!(
        timeless(&found).differing(&timeless(&desktop), 2),
        Some(0),
        "the overview and the switcher left the screen other than they found it, in {:?}",
        differ_where(&found, &desktop)
    );
}

/// The System Settings, whose search provider answers "power" with its
/// Power page, where no app of the kit is found by the word.
const SETTINGS: &str = "de.ts13.atomos.SystemSettings";

/// The least share of the screen a window of the System Settings covers
/// over the desktop it opened on: its window, some 900 by 600 pixels at
/// 1280x800, takes more than half of the screen, where the overview left
/// draws nothing new.
const SETTINGS_SHARE: f64 = 0.2;

/// Return in the overview's search opens its default result of whatever
/// kind (clarity round 36: "power" typed, the System Settings' Power page
/// alone shown, Return did nothing): Super, "power", Return on the
/// desktop `left`, and the System Settings' window comes up over it, the
/// overview left -- liveness only, the 2-processor guest drawing in
/// software. Its app stopped again, the screen is `left` again, so that
/// the switcher finds the desktop [`two_apps_arranged`] made.
fn a_provider_s_result_opened_by_return(machine: &Machine, port: u16, key: &Path, left: &Picture) {
    // The System Settings asked once over the bus first, which starts them
    // as a service, without a window, for a minute (their search
    // provider's `IDLE`): started by the shell's own question on this
    // guest, they answer past the providers' deadline of 1 s, and the
    // search shows nothing for that text (decision 0262, point 6; run
    // 2026-12-31 05:30 on atomos-build2: "did not answer
    // GetInitialResultSet: Timeout was reached" 1.0 s after the bus
    // started them). What the search says meanwhile is roadmap M22.792's.
    let found = as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {SETTINGS} {} org.gnome.Shell.SearchProvider2 \
             GetInitialResultSet as 1 power",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(SETTINGS)
        ),
        "the System Settings answered no search",
    );
    assert!(
        found.contains("\"power\""),
        "the System Settings did not find their Power page: {found}"
    );
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (_, open) = watched(
        machine,
        left,
        Instant::now(),
        OVERVIEW_WITHIN,
        overview_open,
    );
    assert!(open, "{} was not seen", overview_open_criterion());
    machine
        .press(&["p", "o", "w", "e", "r"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = settled(machine, "the search's results for power");
    machine
        .press(&["ret"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The overview's passage over first: while it runs, the windows moving
    // back from their slots change the screen as much as a new window.
    let _ = settled(machine, "the overview left by Return");
    let opened = first_screen_that(machine, "the System Settings opened by Return", |screen| {
        desktop_shown(screen) && changed_share(screen, left) > SETTINGS_SHARE
    });
    println!(
        "Return in the search for power: the overview left and the System Settings shown over \
         {:.3} of the screen",
        changed_share(&opened, left)
    );
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop {}",
            atomos_app_id::app_unit(SETTINGS)
        ),
        "the System Settings could not be stopped",
    );
    let closed = settled(machine, "the System Settings closed");
    assert_eq!(
        timeless(&closed).differing(&timeless(left), 2),
        Some(0),
        "the System Settings closed left the desktop other than it was, in {:?}",
        differ_where(&closed, left)
    );
}

/// The share of `screen` that differs from `from` by more than 2 in a
/// channel; the whole of it where the two differ in size.
#[expect(
    clippy::cast_precision_loss,
    reason = "a count of a screen's pixels, far below 2^52"
)]
fn changed_share(screen: &Picture, from: &Picture) -> f64 {
    let changed = screen.differing(from, 2).unwrap_or(screen.pixels.len());
    changed as f64 / screen.pixels.len().max(1) as f64
}

/// The switcher's list, `#2e2e33`, as the shell's switcher draws it
/// (`atomos-shell`'s `data/style.css`, `$osd_bg_color`).
const SWITCHER_LIST: [u8; 3] = [0x2e, 0x2e, 0x33];

/// The share of the screen over which the shell's switcher list is seen:
/// its colour, give or take 2, over more than a hundredth of it. Unlike the
/// overview, the list is judged on the whole screen, since it is drawn in
/// the middle, where the windows lie: no app of the kit draws the colour
/// over a thousandth of the screen, nor all of them together over this
/// share -- each app's reference picture, held so by the tests below.
const SWITCHER_SHOWN_OVER: f64 = 0.01;

/// Whether `screen` shows the shell's switcher list: its colour over more
/// than [`SWITCHER_SHOWN_OVER`] of the screen.
pub(crate) fn switcher_list_shown(screen: &Picture) -> bool {
    screen.share_of(SWITCHER_LIST, 2) > SWITCHER_SHOWN_OVER
}

/// The shell's switcher list on the desktop `left`: Alt held, Tab, the
/// list shows a moment later and stays while Alt is; letting Alt go
/// switches to the application used before, and the list is gone. Answers
/// the screen the switch left.
fn the_switcher_s_list_shows_while_alt_is_held(machine: &Machine, left: &Picture) -> Picture {
    // Alt held, Tab: the popup shows a moment later, and stays while Alt is.
    let mut qmp = machine.monitor().expect("QMP");
    for (key, down) in [("alt", true), ("tab", true), ("tab", false)] {
        atomos_testkit_machines::screen::hold(&mut qmp, key, down)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    drop(qmp);
    let shown = Instant::now();
    let (taken, popup) = watched(machine, left, shown, OVERVIEW_WITHIN, switcher_list_shown);
    println!(
        "the switcher's popup, Tab pressed to shown, each picture: {}",
        course(&taken)
    );
    assert!(
        popup,
        "the switcher's popup never showed while Alt was held"
    );
    let mut qmp = machine.monitor().expect("QMP");
    atomos_testkit_machines::screen::hold(&mut qmp, "alt", false)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(qmp);
    let after = settled(machine, "the switch made");
    assert!(!switcher_list_shown(&after), "the popup stayed");
    after
}

/// The switcher on the desktop the overview left, `left`, the Calculator
/// above the Clocks and focused: Alt held, Tab steps through the
/// applications in the order they were last used, Shift+Tab is a step as
/// well, and letting Alt go raises and focuses the application chosen --
/// each switch proven by the screen it leaves: the Calculator's is `left`
/// to the pixel, the Clocks' is held to its reference picture
/// ([`SWITCHED`]). With two applications a step back lands where a step
/// on does: which way Shift+Tab steps is proven by the compositor's own
/// tests (`the_switcher_goes_back_with_shift_and_the_arrows_and_ends_by_escape_return_or_space`).
/// The step to the Clocks shows the shell's switcher list while Alt is held
/// ([`the_switcher_s_list_shows_while_alt_is_held`]): the list is the
/// switcher component's to draw (roadmap M22.152; D-20261222-2030), and
/// the compositor draws none of its own.
fn the_switcher(machine: &Machine, left: &Picture) {
    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join(SWITCHED);
    // Two steps on from the Calculator: to the Clocks, then round the end
    // of the two applications back to the Calculator, which stays above
    // and focused. A switch that did nothing would leave the same screen:
    // the step to the Clocks below tells the two apart.
    let round = switched_by(machine, &[Step::On, Step::On], "round the applications");
    assert_eq!(
        timeless(&round).differing(&timeless(left), 2),
        Some(0),
        "two steps on with Alt held did not come round to the Calculator: the screen is not \
         the one before the switch, in {:?}",
        differ_where(&round, left)
    );
    // One step: the Clocks, the application used before, raised over the
    // Calculator's corner and focused, the Calculator behind it.
    let clocks = the_switcher_s_list_shows_while_alt_is_held(machine, left);
    let changed = timeless(&clocks)
        .differing(&timeless(left), 2)
        .unwrap_or(usize::MAX);
    println!("the switch to the Clocks: {changed} pixels changed");
    assert!(
        changed > 1000,
        "letting Alt go raised and focused no other app: {changed} pixels changed"
    );
    let kept = kept_picture("switched", &clocks);
    let held = atomos_testkit_machines::screen::held_to(&timeless(&clocks), &reference, SLACK)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!("the Clocks switched to: {held}");
    assert!(
        held.holds(),
        "the switch to the Clocks drew other than {}: {held}; {}",
        reference.display(),
        look_at(&kept)
    );
    // The Clocks now used last: a step on chooses the Calculator, a step
    // back the Clocks again, which stays above and focused.
    let back_again = switched_by(machine, &[Step::On, Step::Back], "a step on and one back");
    assert_eq!(
        timeless(&back_again).differing(&timeless(&clocks), 2),
        Some(0),
        "a step on and one back with Alt held did not stay on the Clocks: the screen is not \
         the one the switch to the Clocks left, in {:?}",
        differ_where(&back_again, &clocks)
    );
    // One step: the Calculator raised and focused again, nothing else
    // moved.
    let back = switched_by(machine, &[Step::On], "the switch back");
    assert_eq!(
        timeless(&back).differing(&timeless(left), 2),
        Some(0),
        "switched back, the screen is not the one before the switch, in {:?}",
        differ_where(&back, left)
    );
}

/// A step of the switcher while Alt is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Tab: the next application.
    On,
    /// Shift+Tab: the one before.
    Back,
}

/// Alt held, each of `steps` pressed and let go in turn, then Alt let go;
/// answers the screen settled after it, `what` naming it. Every key goes
/// over one connection to the monitor by QMP's `input-send-event`, which
/// QEMU hands the guest at once and in order: `send-key` queues each
/// release behind its hold time, and Alt's release, sent at once, would
/// overtake the steps still queued.
fn switched_by(machine: &Machine, steps: &[Step], what: &str) -> Picture {
    let mut qmp = machine.monitor().expect("QMP");
    let mut key = |name: &str, down: bool| {
        atomos_testkit_machines::screen::hold(&mut qmp, name, down)
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
    };
    key("alt", true);
    for &step in steps {
        let shifted = step == Step::Back;
        if shifted {
            key("shift", true);
        }
        key("tab", true);
        key("tab", false);
        if shifted {
            key("shift", false);
        }
    }
    key("alt", false);
    drop(qmp);
    settled(machine, what)
}

/// The reference picture of the switch to the Clocks in [`the_switcher`]:
/// the two apps [`two_apps_arranged`] arranged, the Clocks raised over the
/// Calculator's corner and focused -- its header bar drawn active, the
/// Calculator's in its backdrop state, so that the picture holds the focus
/// as well as the order.
const SWITCHED: &str = "tests/golden/desktop/switched.ppm.gz";

/// The rows of the dock's band at least this many pixels of the dock's
/// colour wide: rows of the dock's background, which no other part of the
/// open overview's band draws so wide.
const DOCK_ROW_PIXELS: usize = 100;

/// From the dock's left edge to the middle of its first item, in pixels:
/// the dock's padding at its sides (10), an item's margin (2) and half an
/// item's tile -- its 48-pixel icon and 6 pixels round it, 30 --
/// (`atomos-shell`'s `data/style.css`, `.dash-background`, `.dash-item`,
/// `.dash .overview-icon`).
const DOCK_FIRST_ITEM: usize = 42;

/// Where the dock's first item is on `screen`, the open overview: the
/// dock's background found in the screen's bottom quarter -- its rows
/// [`DOCK_ROW_PIXELS`] wide in its colour --, its first item
/// [`DOCK_FIRST_ITEM`] right of the background's left edge in the
/// background's middle row. None where no dock is drawn.
pub(crate) fn first_dock_item(screen: &Picture) -> Option<(u32, u32)> {
    let dash = |pixel: &[u8; 3]| {
        pixel
            .iter()
            .zip(DASH)
            .all(|(channel, wanted)| channel.abs_diff(wanted) <= 2)
    };
    let rows: Vec<(usize, &[[u8; 3]])> = screen
        .pixels
        .chunks(screen.width)
        .enumerate()
        .skip(screen.height * 3 / 4)
        .filter(|(_, row)| row.iter().filter(|pixel| dash(pixel)).count() >= DOCK_ROW_PIXELS)
        .collect();
    let (top, bottom) = (rows.first()?.0, rows.last()?.0);
    let middle = usize::midpoint(top, bottom);
    let (_, row) = rows.iter().find(|(at, _)| *at >= middle)?;
    let left = row.iter().position(dash)?;
    Some((
        u32::try_from(left + DOCK_FIRST_ITEM).ok()?,
        u32::try_from(middle).ok()?,
    ))
}

/// Escape leaves the overview that a failed launch from the dock left
/// open, and the next start begins from a closed overview (the brief
/// 00-overviewescape; laptopappstarts' guest runs 7 and 9, 2026-12-29:
/// a dock's item clicked, its app's unit stopped before its window came,
/// "Failed to launch" said, and two Escapes left the overview open). Every
/// app of the kit is stopped and its unit masked for this boot, so that the
/// bus is refused the start of whichever app the dock's first item is: a
/// failed launch every time, where a stop after the click races the app's
/// own answer. Super, a click on the dock's first item -- the keyboard
/// goes to the dock --, the shell's word that the launch failed, the
/// overview still open; one Escape, through the machine's own keyboard,
/// and the desktop is shown. The units unmasked, Super and the same click
/// start the app: the overview opened from the desktop and left as the app
/// came up, its window on the desktop. Every app is stopped again.
pub(crate) fn escape_leaves_the_overview_a_failed_dock_launch_left_open(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let units = quoted(&app_units());
    let _ = every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        &format!("systemctl --user mask --runtime {units}"),
        "the apps' units could not be masked",
    );
    let since = machine_now(port, root);
    let overview = overview_opened_by_super(machine);
    let item = first_dock_item(&overview)
        .unwrap_or_else(|| panic!("no dock on the open overview's screen"));
    println!("the dock's first item at {item:?}");
    clicked_and_parked(machine, item);
    said_in_the_journal_of(
        port,
        root,
        ("", since),
        "could not be launched: ",
        Timeout::Answer.duration(),
    );
    let failed = settled(machine, "the launch failed");
    assert!(
        overview_open(&failed),
        "the overview was left by the launch that failed, not by Escape: {}",
        overview_open_criterion()
    );
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let left = settled(machine, "Escape pressed after the dock's click");
    assert!(
        desktop_shown(&left),
        "Escape left the overview open after a click on the dock whose launch failed: {}",
        desktop_shown_criterion()
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user unmask --runtime {units}"),
        "the apps' units could not be unmasked",
    );
    // The next start, from the closed overview.
    let _ = overview_opened_by_super(machine);
    clicked_and_parked(machine, item);
    let started = first_screen_that(machine, "the app started from the dock", |screen| {
        desktop_shown(screen) && below_the_bar(screen, BAR_HEIGHT).share_of(BACKGROUND, 2) < 0.99
    });
    assert!(desktop_shown(&started), "{}", desktop_shown_criterion());
    let _ = every_app_stopped(machine, port, key);
}

/// Super pressed on the desktop, and the screen once the overview is open
/// and still.
fn overview_opened_by_super(machine: &Machine) -> Picture {
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = first_screen_that(machine, "the overview opening", overview_open);
    let open = settled(machine, "the overview open");
    assert!(
        overview_open(&open),
        "the overview did not stay open: {}",
        overview_open_criterion()
    );
    open
}

/// A click of the left button at `at`, the pointer parked again after it.
fn clicked_and_parked(machine: &Machine, at: (u32, u32)) {
    let mut qmp = machine.monitor().expect("QMP");
    atomos_testkit_machines::screen::click(&mut qmp, at, SCREEN, Button::Left, 1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_testkit_machines::screen::point(&mut qmp, PARKED, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_testkit_machines::screen::Picture;

    use super::{
        BAR_HEIGHT, SWITCHER_LIST, SWITCHER_SHOWN_OVER, desktop_shown, desktop_shown_criterion,
        first_dock_item, overview_open, overview_open_criterion, switcher_list_shown,
    };

    /// A picture of the screen in `tests/`, a binary PPM compressed by
    /// gzip, which no test writes.
    fn picture(file: &str) -> Picture {
        let file = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(file);
        atomos_testkit_machines::screen::reference(
            &file,
            "a screen a QEMU run kept, never written by a test",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The reference picture of each app of the kit, drawn alone where the
    /// session places it (`every_app_draws` in [`super::super::desktop`]).
    fn every_app_alone() -> Vec<(&'static str, Picture)> {
        atomos_programs::desktop()
            .into_iter()
            .filter(|program| program.role == atomos_programs::Role::App)
            .map(|app| {
                (
                    app.name,
                    picture(&format!("golden/desktop/{}.ppm.gz", app.name)),
                )
            })
            .collect()
    }

    #[test]
    fn the_desktop_is_seen_whichever_window_lies_in_front_the_camera_s_dark_one_too() {
        // The screen the effect run of train G (901ef8a542) waited on for
        // the overview left, which had long gone -- all ten pictures it kept
        // were this one: the Calculator in front of the Camera, whose dark
        // window is the overview's colour over a quarter of the screen.
        let screen = picture("fixtures/desktop/overview-left-dark-window-in-front.ppm.gz");
        assert!(desktop_shown(&screen));
        // Nor is the Camera's dark window taken for the overview open, which
        // the memory claim waits for before it looks for the desktop.
        assert!(!overview_open(&screen));
        // Nor is the dark window taken for the switcher's list.
        assert!(!switcher_list_shown(&screen));
    }

    #[test]
    fn every_app_of_the_kit_leaves_the_screen_s_left_edge_to_the_desktop() {
        // Each app centred where the session places it: a window cascaded
        // past others only moves down and to the right of that place, so
        // no order of the session's windows covers the edge.
        let apps = every_app_alone();
        assert!(apps.len() >= 9, "{} apps", apps.len());
        for (app, screen) in &apps {
            assert!(desktop_shown(screen), "{app}");
            assert!(!overview_open(screen), "{app}");
        }
        // The two apps the overview's claim arranges, the Clocks dragged to
        // the left, and the switch between them.
        for arranged in [
            "golden/desktop/arranged.ppm.gz",
            "golden/desktop/switched.ppm.gz",
        ] {
            assert!(desktop_shown(&picture(arranged)), "{arranged}");
        }
    }

    #[test]
    fn the_windows_of_the_kit_draw_less_of_the_switcher_s_colour_than_its_list_is_seen_by() {
        // Each under a thousandth of the screen, and all of them side by
        // side, none hiding another, under the share the list is seen by:
        // more of the colour than any order of the session's windows shows.
        let apps = every_app_alone();
        for (app, screen) in &apps {
            let share = screen.share_of(SWITCHER_LIST, 2);
            assert!(share < 0.001, "{app}: {share} of the screen");
        }
        let together: f64 = apps
            .iter()
            .map(|(_, screen)| screen.share_of(SWITCHER_LIST, 2))
            .sum();
        assert!(together < SWITCHER_SHOWN_OVER, "{together} of the screen");
    }

    #[test]
    fn the_overview_open_is_seen_and_refused_as_the_desktop() {
        // The overview at rest, Super pressed in the memory claim's session
        // with every app running (the probe of block overviewleft on
        // develop 9a4eb681d9, its run atomos-overviewleft-qemu-20261226T004916),
        // the System Monitor's window in front.
        let screen = picture("fixtures/desktop/overview-open.ppm.gz");
        assert!(overview_open(&screen));
        assert!(!desktop_shown(&screen));
    }

    #[test]
    fn the_bar_draws_one_row_below_its_height_and_the_edge_begins_after_it() {
        // Every reference picture of the desktop and the open overview: the
        // row at the bar's height is the bar's black across the whole width,
        // the row below it no longer.
        let mut screens = every_app_alone();
        screens.push((
            "the overview open",
            picture("fixtures/desktop/overview-open.ppm.gz"),
        ));
        for (what, screen) in &screens {
            let row = |at: usize| {
                screen
                    .pixels
                    .chunks(screen.width)
                    .nth(at)
                    .unwrap_or_default()
            };
            let (bar, below) = (row(BAR_HEIGHT), row(BAR_HEIGHT + 1));
            assert!(
                !bar.is_empty() && bar.iter().all(|pixel| *pixel == [0; 3]),
                "{what}"
            );
            assert!(
                !below.is_empty() && below.iter().all(|pixel| *pixel != [0; 3]),
                "{what}"
            );
        }
    }

    /// Verifies: M22.763. Technique: partition. Oracle: observation.
    ///
    /// The dock's first item is found on the open overview's reference
    /// screen, where its background spans rows 704 to 787 and starts at
    /// column 322 in its middle row, and on no screen without a dock: the
    /// desktop's.
    #[test]
    fn the_dock_s_first_item_is_found_on_the_open_overview_alone() {
        let open = picture("fixtures/desktop/overview-open.ppm.gz");
        assert_eq!(first_dock_item(&open), Some((364, 745)));
        let (x, y) = (364_usize, 745_usize);
        assert_ne!(
            open.pixels[y * open.width + x],
            super::DASH,
            "found the dock's background, not its item"
        );
        let desktop = Picture {
            width: 1280,
            height: 800,
            pixels: vec![atomos_palette::BACKGROUND; 1280 * 800],
        };
        assert_eq!(first_dock_item(&desktop), None);
    }

    #[test]
    fn a_red_wait_says_the_edge_and_the_colour_it_judged() {
        assert_eq!(
            overview_open_criterion(),
            "the overview open: the screen's left edge, x 0..=63, y 33..=799, wholly its colour \
             #222226"
        );
        assert_eq!(
            desktop_shown_criterion(),
            "the desktop shown, the overview left: the screen's left edge, x 0..=63, y 33..=799, \
             wholly the background #241f31"
        );
    }
}
