// SPDX-License-Identifier: Apache-2.0

//! The activities overview and the window switcher on the desktop machine
//! (roadmap M22.152): Super opens the overview, the pointer lifts a window
//! in it, Escape leaves it; Alt held, Tab steps through the applications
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
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::screen::Picture;

use super::booted::tail;
use super::desktop::{
    PARKED, SCREEN, SLACK, differ_where, kept_picture, look_at, settled, timeless,
    two_apps_arranged,
};
use super::frames::each_frame_s_record_while;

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
        let changed = now.differing(from, 2).unwrap_or(now.pixels.len());
        #[expect(
            clippy::cast_precision_loss,
            reason = "a count of a screen's pixels, far below 2^52"
        )]
        let share = changed as f64 / now.pixels.len().max(1) as f64;
        taken.push((since.elapsed(), share));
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
/// ([`two_apps_arranged`], held to its reference picture), so that they
/// are on the screen, as the overview's places and the pointer's are
/// measured for, whatever the claims before it left open. Super alone
/// opens the overview, which comes to rest wholly open with no other input
/// to drive it (the owner's "nothing happens, then the overview appears",
/// 2026-12-22); the pointer on a window highlights it: it grows, with no
/// outline (the owner, 2026-12-23 07:42);
/// Escape leaves; Alt held, Tab steps through the applications and letting
/// Alt go raises and focuses the one chosen ([`the_switcher`]). Switched
/// back and the pointer returned, the screen is the one it found.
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
        desktop.share_of(BACKDROP, 2) < 0.01,
        "the overview is not open yet"
    );
    let pressed = Instant::now();
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Wholly open, the overview's own colour covers the output round its
    // workspace: a fifth of it and more at 1280x800.
    let (taken, open) = watched(machine, &desktop, pressed, OVERVIEW_WITHIN, |now| {
        now.share_of(BACKDROP, 2) > 0.15
    });
    println!(
        "the overview, Super pressed to wholly open, each picture: {}",
        course(&taken)
    );
    assert!(
        open,
        "the overview did not come to rest open within {OVERVIEW_WITHIN:?}\n{}",
        tail(&plain(&machine.said()))
    );
    let overview = settled(machine, "the overview");
    assert!(overview.share_of(BACKDROP, 2) > 0.15);
    // The pointer on the left half of the workspace: on the first window,
    // which lifts -- grows by 5 pixels each side at its longer side -- with
    // its close button on its top right corner, and no outline.
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), (358, 400), SCREEN)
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
        left.share_of(BACKDROP, 2) < 0.01,
        "the overview was not left"
    );
    the_switcher(machine, &left);
    // The pointer back where [`two_apps_arranged`] left it: the screen is
    // the one the claim arranged, for the overview and the switcher leave
    // nothing behind them.
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), PARKED, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let found = settled(machine, "the pointer back");
    assert_eq!(
        timeless(&found).differing(&timeless(&desktop), 2),
        Some(0),
        "the overview and the switcher left the screen other than they found it, in {:?}",
        differ_where(&found, &desktop)
    );
}

/// The switcher's list, `#2e2e33`, as the shell's switcher draws it
/// (`atomos-shell`'s `data/style.css`, `$osd_bg_color`).
pub(crate) const SWITCHER_LIST: [u8; 3] = [0x2e, 0x2e, 0x33];

/// The shell's switcher list on the desktop `left`: Alt held, Tab, the
/// list shows a moment later and stays while Alt is; letting Alt go
/// switches to the application used before, and the list is gone. Answers
/// the screen the switch left.
fn the_switcher_s_list_shows_while_alt_is_held(machine: &Machine, left: &Picture) -> Picture {
    // Alt held, Tab: the popup shows a moment later, and stays while Alt is.
    let mut qmp = machine.monitor().expect("QMP");
    for (key, down) in [("alt", true), ("tab", true), ("tab", false)] {
        atomos_testkit::screen::hold(&mut qmp, key, down)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    drop(qmp);
    let shown = Instant::now();
    let (taken, popup) = watched(machine, left, shown, OVERVIEW_WITHIN, |now| {
        now.share_of(SWITCHER_LIST, 2) > 0.01
    });
    println!(
        "the switcher's popup, Tab pressed to shown, each picture: {}",
        course(&taken)
    );
    assert!(
        popup,
        "the switcher's popup never showed while Alt was held"
    );
    let mut qmp = machine.monitor().expect("QMP");
    atomos_testkit::screen::hold(&mut qmp, "alt", false)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(qmp);
    let after = settled(machine, "the switch made");
    assert!(after.share_of(SWITCHER_LIST, 2) < 0.01, "the popup stayed");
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
    let held = atomos_testkit::screen::held_to(&timeless(&clocks), &reference, SLACK)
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
        atomos_testkit::screen::hold(&mut qmp, name, down)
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
