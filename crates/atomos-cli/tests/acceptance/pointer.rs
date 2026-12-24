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
//!   bare background therefore leaves every picture as it was -- where the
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
use std::time::{Duration, Instant};

use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop::{SCREEN, as_ada, every_app_stopped, served, settled, the_session_s_apps_run};
use super::frames::{COMMAND, said};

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

/// What the compositor says once it shows the pointer on the cursor planes
/// (`atomos_compositor::kms::cursor`).
const ON_THE_PLANES: &str = "the pointer is shown on the heads' cursor planes";

/// What the compositor says where it gives the cursor plane up and draws
/// the pointer into the frames (`atomos_compositor::kms::cursor`).
const GIVEN_UP: &str = "the pointer is drawn into the frames, not on the cursor plane";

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

/// The smallest rectangle, its corners `(left, top)` and `(right,
/// bottom)`, holding every pixel in which `picture` differs from `before`;
/// none where they are the same, or of other sizes.
fn changed_within(before: &Picture, picture: &Picture) -> Option<((usize, usize), (usize, usize))> {
    if (before.width, before.height) != (picture.width, picture.height) {
        return None;
    }
    let width = picture.width.max(1);
    before
        .pixels
        .iter()
        .zip(&picture.pixels)
        .enumerate()
        .filter(|(_, (was, is))| was != is)
        .map(|(at, _)| (at % width, at / width))
        .fold(None, |within, (x, y)| match within {
            None => Some(((x, y), (x, y))),
            Some(((left, top), (right, bottom))) => {
                Some(((left.min(x), top.min(y)), (right.max(x), bottom.max(y))))
            }
        })
}

/// The pointer moved to each of [`POINTS`] over QMP, asked anew for each
/// as [`super::desktop`] asks it; after each, `seen` is handed the screen
/// as it then shows, after long enough that a frame drawn for the move --
/// three of the software rasteriser's take 621 ms on the reference VM
/// (measurement 0187) -- is on it.
fn moved_through(machine: &Machine, mut seen: impl FnMut((u32, u32), Picture)) {
    for point in POINTS {
        atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), point, SCREEN)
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
fn stopped(port: u16, key: &Path) {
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
/// `port` with `key`: moved over the bare background, no picture of the
/// screen changes; moved again across a window -- whose toolkit gives the
/// pointer images of its own as it enters, which the compositor draws into
/// the plane's buffer -- and the compositor, stopped and waited for until
/// it ended, says it showed at least the first moves on the plane, and it
/// never gave the plane up.
pub(crate) fn the_pointer_moves_on_its_plane(machine: &Machine, port: u16, key: &Path) {
    served(machine);
    let units = the_session_s_apps_run(machine, port, key);
    let bare = every_app_stopped(machine, port, key);
    let mut changed = Vec::new();
    moved_through(machine, |point, shown| {
        assert!(
            bare_around(&bare, point),
            "the pointer at {point:?} is near more than the background"
        );
        let differing = shown.differing(&bare, 0);
        println!(
            "the pointer at {point:?}: {differing:?} pixel(s) of the frame changed, within {:?}",
            changed_within(&bare, &shown)
        );
        if differing != Some(0) {
            changed.push(point);
        }
    });

    // A window under the pointer's path: the first app of the kit.
    let unit = units.first().expect("the kit has apps");
    as_ada(
        port,
        key,
        &format!("systemctl --user start {unit}"),
        &format!("{unit} could not be started"),
    );
    let deadline = Instant::now() + Timeout::Boot.duration();
    let drawn = loop {
        let shown = settled(machine, unit);
        if shown.share_of(BACKGROUND, 2) < 0.95 {
            break shown;
        }
        assert!(
            Instant::now() < deadline,
            "{unit} drew no window\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the screen read every second until the app's window is drawn on it; the event it should wait on instead: the compositor's line of the window's first frame, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_secs(1));
    };
    let over_it = POINTS
        .iter()
        .filter(|point| !bare_around(&drawn, **point))
        .count();
    assert!(
        over_it > 0,
        "no point of the pointer's path is on {unit}'s window"
    );
    moved_through(machine, |_, _| {});
    println!("the pointer moved across {unit}: {over_it} of its points on its window");

    stopped(port, key);
    let statistics = said(
        machine,
        |line| line.contains("frames: ") && line.contains(" differing;"),
        Timeout::Answer.duration(),
    );
    println!("{statistics}");
    let console = plain(&machine.said());
    for line in console
        .lines()
        .filter(|line| line.contains("the pointer is "))
    {
        println!("{line}");
    }
    assert!(
        console.contains(ON_THE_PLANES),
        "the compositor never said it shows the pointer on the cursor planes:\n{}",
        tail(&console)
    );
    assert!(
        !console.contains(GIVEN_UP),
        "the compositor gave the cursor plane up:\n{}",
        tail(&console)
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
fn what_changed_is_held_by_its_smallest_rectangle() {
    let before = Picture {
        width: 4,
        height: 3,
        pixels: vec![BACKGROUND; 12],
    };
    assert_eq!(changed_within(&before, &before), None);
    let mut picture = before.clone();
    picture.pixels[4 + 1] = [0, 0, 0];
    picture.pixels[2 * 4 + 3] = [0, 0, 0];
    assert_eq!(changed_within(&before, &picture), Some(((1, 1), (3, 2))));
    let other = Picture {
        width: 3,
        height: 4,
        pixels: vec![BACKGROUND; 12],
    };
    assert_eq!(changed_within(&before, &other), None);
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
