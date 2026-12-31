// SPDX-License-Identifier: Apache-2.0

//! The pointer on a GPU's cursor plane (decision 0289): moved by a person,
//! it is shown by a commit of the plane alone, and no frame of the screen
//! is drawn for it.
//!
//! The machine is the desktop machine of [`super::desktop`] on a GPU with a
//! cursor plane -- QEMU's virtio GPU, whose plane the image's own kernel
//! drives (`virtio_gpu`). Two oracles, each the other's control:
//!
//! - **The frames.** QEMU's picture of the screen (`screendump`) is the
//!   scanned-out frame alone: a virtio GPU's cursor is handed to QEMU's
//!   display apart from it, and is on no picture. A pointer moved over the
//!   bare background therefore leaves every picture as it was but for the
//!   clock in the shell's panel, which turns by itself -- where the
//!   compositor drew it into the frames instead, as on QEMU's standard VGA,
//!   which has no cursor plane, every picture shows it where it rests.
//! - **The compositor's word.** Its statistics, said as it stops, count the
//!   moves it showed on the plane; a pointer drawn nowhere would leave the
//!   pictures as they were too, and is told apart by this count.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::Duration;

use atomos_journal::message::compositor::{
    COMPOSITOR_POINTER_PLANES, COMPOSITOR_POINTER_PLANES_GIVEN_UP,
};
use atomos_palette::BACKGROUND;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::{Machine, plain};
use atomos_testkit_machines::screen::Picture;

use super::booted::tail;
use super::compositor;
use super::desktop::{
    SCREEN, app_identifiers, as_ada, every_app_stopped, first_screen_that, settled, timeless,
    until_logged_in,
};
use super::desktop_apps::opened;
use super::desktop_served::served;
use super::frames::{COMMAND, statistics_after, statistics_said};
use super::pooled::as_root;

/// Where the pointer is moved to, one after another: a grid over the
/// screen of 1280x800, clear of its edges.
const POINTS: [(u32, u32); 12] = [
    (160, 130),
    (480, 130),
    (800, 130),
    (1120, 130),
    (1120, 400),
    (800, 400),
    (480, 400),
    (160, 400),
    (160, 670),
    (480, 670),
    (800, 670),
    (1120, 670),
];

/// How far around a point the screen must be bare for the pointer to rest
/// over no surface there, in pixels: a window takes the pointer past what
/// it draws, by the margin it is resized at.
const CLEAR: u32 = 24;

/// What the compositor's statistics say of the pointer's moves on its
/// plane, before their number (`atomos_compositor::statistics`).
const ON_ITS_PLANE: &str = "; the pointer on its plane: ";

/// How the compositor's entry of where it shows the pointer
/// ([`COMPOSITOR_POINTER_PLANES`]) starts where it shows it on the cursor
/// planes (`atomos_compositor::kms::cursor`): one message holds that and
/// the pointer drawn into the frames, told apart by their text alone.
const ON_THE_PLANES: &str = "the pointer is shown on the heads' cursor planes";

/// Whether every pixel of `picture` within [`CLEAR`] of `point` is the
/// compositor's background.
fn bare_around(picture: &Picture, (x, y): (u32, u32)) -> bool {
    let rows = y.saturating_sub(CLEAR)..=y.saturating_add(CLEAR);
    let columns = x.saturating_sub(CLEAR)..=x.saturating_add(CLEAR);
    rows.into_iter().all(|row| {
        columns.clone().all(|column| {
            let at = usize::try_from(row).expect("a row") * picture.width
                + usize::try_from(column).expect("a column");
            picture.pixels.get(at) == Some(&BACKGROUND)
        })
    })
}

/// The pointer moved to each of [`POINTS`] over QMP, asked anew for each
/// as [`super::desktop`] asks it; after each, `seen` is handed the screen
/// as it then shows, after long enough that a frame drawn for the move --
/// three of the software rasteriser's take 621 ms on the reference VM
/// (measurement 0187) -- is on it.
fn moved_through(machine: &Machine, mut seen: impl FnMut((u32, u32), Picture)) {
    for point in POINTS {
        atomos_testkit_machines::screen::point(&mut machine.monitor().expect("QMP"), point, SCREEN)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        #[expect(
            clippy::disallowed_methods,
            reason = "the time a frame drawn for the move would take to reach the screen (measurement 0187): that none is drawn is the test's subject, read after that span"
        )]
        std::thread::sleep(Duration::from_millis(800));
        let shown = machine
            .screen()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        seen(point, shown);
    }
}

/// How many moves the compositor's statistics `line` says it showed on the
/// cursor plane; none where it says nothing of the plane.
fn moves_on_its_plane(line: &str) -> u64 {
    line.split_once(ON_ITS_PLANE)
        .and_then(|(_, after)| after.split_once(" moves shown"))
        .map_or(0, |(count, _)| count.parse().expect("a count of moves"))
}

/// The compositor stopped by `ada`, logged in over SSH at `port` with
/// `key`: SIGTERM sent to each of its processes, and waited for until every
/// one of them has ended, for at most [`Timeout::Answer`]. It says its
/// statistics before its session is dropped -- the cursor planes'
/// framebuffers removed with it -- and a machine ended at that line would
/// end it midway; its unit, `Restart=always`, starts another, which this
/// waits for none of.
pub(crate) fn stopped(port: u16, key: &Path) {
    let seconds = Timeout::Answer.duration().as_secs();
    as_ada(
        port,
        key,
        &format!(
            "pids=; for process in /proc/[0-9]*; do \
               if [ \"$(cat $process/comm 2>/dev/null)\" = {COMMAND} ]; then \
                 pids=\"$pids ${{process#/proc/}}\"; fi; done; \
             [ -n \"$pids\" ] || {{ echo no compositor runs; exit 1; }}; \
             kill -TERM $pids || exit 1; \
             waited=0; while [ $waited -lt {seconds} ]; do \
               left=; for pid in $pids; do [ -e /proc/$pid ] && left=$pid; done; \
               [ -z \"$left\" ] && exit 0; \
               sleep 1; waited=$((waited + 1)); done; \
             echo \"the compositor $left still runs after {seconds} s\"; exit 1"
        ),
        "the compositor did not stop on SIGTERM",
    );
}

/// The pointer on `machine`'s cursor plane, `ada` logged in over SSH at
/// `port` with `key` ([`until_logged_in`]): moved over the bare
/// background, no picture of the screen changes but for the panel's clock ([`timeless`]); moved again
/// across a window -- whose toolkit gives the pointer images of its own as
/// it enters, which the compositor draws into the plane's buffer; the
/// first app of the kit's, opened by its name on the session bus -- and the
/// compositor, stopped and waited for until it ended, says it showed at
/// least the first moves on the plane, and it never gave the plane up.
pub(crate) fn the_pointer_moves_on_its_plane(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let _served = served(machine, port, root);
    until_logged_in(machine, port, key);
    let bare = every_app_stopped(machine, port, key);
    let still = timeless(&bare);
    let mut changed = Vec::new();
    moved_through(machine, |point, shown| {
        assert!(
            bare_around(&bare, point),
            "the pointer at {point:?} is near more than the background"
        );
        let shown = timeless(&shown);
        let differing = shown.differing(&still, 0);
        println!(
            "the pointer at {point:?}: {differing:?} pixel(s) of the frame changed, within {:?}",
            still.changed(&shown).map(|(_, region)| region.to_string())
        );
        if differing != Some(0) {
            changed.push(point);
        }
    });

    // A window under the pointer's path: the first app of the kit, opened
    // by its name on the session bus as a launcher opens it.
    let identifiers = app_identifiers();
    let app = *identifiers.first().expect("the kit has apps");
    opened(port, key, &[app]);
    // The window waited for as every app's is, by the screen that first
    // shows it; the points are read from the screen once it is still, the
    // window drawn whole.
    first_screen_that(machine, &format!("{app}'s window"), |shown| {
        shown.share_of(BACKGROUND, 2) < 0.95
    });
    let drawn = settled(machine, app);
    assert!(
        drawn.share_of(BACKGROUND, 2) < 0.95,
        "{app}'s window is gone from the still screen\n{}",
        tail(&plain(&machine.said()))
    );
    let over_it = POINTS
        .iter()
        .filter(|point| !bare_around(&drawn, **point))
        .count();
    assert!(
        over_it > 0,
        "no point of the pointer's path is on {app}'s window"
    );
    moved_through(machine, |_, _| {});
    println!("the pointer moved across {app}: {over_it} of its points on its window");

    // The statistics of the compositor stopped here: an earlier one of the
    // boot -- stopped as a claim killed the workload -- said its own.
    let before = statistics_said(port, root);
    stopped(port, key);
    let statistics = statistics_after(machine, (port, root), before);
    println!("{statistics}");
    let planes = compositor::read_through(
        &|script| as_root(port, root, script),
        &[
            &COMPOSITOR_POINTER_PLANES,
            &COMPOSITOR_POINTER_PLANES_GIVEN_UP,
        ],
    );
    let shown = compositor::Listing(&planes);
    println!("{shown}");
    assert!(
        compositor::of(&planes, &COMPOSITOR_POINTER_PLANES)
            .iter()
            .any(|entry| entry.text.starts_with(ON_THE_PLANES)),
        "the compositor never said it shows the pointer on the cursor planes:\n{shown}"
    );
    assert!(
        compositor::first(&planes, &COMPOSITOR_POINTER_PLANES_GIVEN_UP).is_none(),
        "the compositor gave the cursor plane up:\n{shown}"
    );
    let shown = moves_on_its_plane(&statistics);
    assert!(
        shown >= u64::try_from(POINTS.len()).expect("a count"),
        "{shown} moves shown on the cursor plane, of {} over the bare background: {statistics}",
        POINTS.len()
    );
    assert!(
        changed.is_empty(),
        "the pointer moved to {changed:?} changed the frame: it was drawn into it"
    );
}

#[test]
fn the_moves_on_the_plane_are_read_from_the_statistics() {
    let said = "frames: 9 drawn, 0 unchanged and not drawn, 9 shown, 0 late; 0 checked \
                against them drawn whole, 0 differing; drawing p50 1 ms, p99 2 ms; damage \
                1.00 % of the output, 1.00 % drawn; the pointer on its plane: 31 moves shown, \
                from the input to the commit p50 1 ms";
    assert_eq!(moves_on_its_plane(said), 31);
    assert_eq!(
        moves_on_its_plane("frames: 9 drawn, 0 differing; damage 1 %"),
        0
    );
}

#[test]
fn a_point_is_bare_only_where_all_around_it_is_the_background() {
    let mut picture = Picture {
        width: 100,
        height: 100,
        pixels: vec![BACKGROUND; 100 * 100],
    };
    assert!(bare_around(&picture, (50, 50)));
    picture.pixels[(50 + usize::try_from(CLEAR).expect("small")) * 100 + 50] = [0, 0, 0];
    assert!(!bare_around(&picture, (50, 50)));
    // Past the picture's edge is no background.
    assert!(!bare_around(&picture, (90, 90)));
}
