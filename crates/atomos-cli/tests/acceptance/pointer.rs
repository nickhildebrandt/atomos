// SPDX-License-Identifier: Apache-2.0

//! The pointer on a GPU's cursor plane (decision 0289): moved by a person,
//! it is shown by a commit of the plane alone, and no frame of the screen
//! is drawn for it.
//!
//! The machine is the desktop machine of [`super::desktop`] on a GPU with a
//! cursor plane -- QEMU's virtio GPU, whose plane the image's own kernel
//! drives (`virtio_gpu`). Two oracles, each the other's control:
//!
//! - **The frames.** The screen as QEMU's VNC server sends it is the
//!   scanned-out frame alone: a virtio GPU's cursor is handed to QEMU's
//!   display apart from it, and is sent apart from the frame, as the
//!   Cursor pseudo-encoding's image (RFC 6143, 7.8.1), never in a
//!   framebuffer update. A pointer moved over the bare background therefore
//!   changes no picture but for the clock in the shell's panel, which turns
//!   by itself -- where the compositor drew it into the frames instead, on
//!   a card without a cursor plane, every picture shows it where it rests.
//! - **The compositor's word.** Its statistics, said as it stops, count the
//!   moves it showed on the plane; a pointer drawn nowhere would leave the
//!   pictures as they were too, and is told apart by this count.
//!
//! And what the plane shows: the image QEMU's VNC server sends of it, held
//! pixel for pixel and by its hotspot to the image of the compositor's
//! pointer theme ([`the_pointer_is_the_theme_s`]), as the compositor's own
//! reader of the theme reads it -- kept once in [`THEME_S_IMAGE`], whose
//! file the machine is held to holding -- so that a blank or another image
//! on the plane is no pass -- as QEMU 10.0.13 and
//! virglrenderer hand it on, measured on atomos-build7 on 2026-12-30: the
//! plane's rows from its bottom (virglrenderer reads a cursor resource back
//! as GL stores a texture, its first row lowest), and a pixel shown where
//! its alpha's high bit is set (the theme's 247 shown, its 80 not).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::Instant;

use atomos_journal::message::compositor::{
    COMPOSITOR_POINTER_PLANES, COMPOSITOR_POINTER_PLANES_GIVEN_UP,
};
use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::rfb::Cursor;
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::compositor;
use super::desktop::{
    SCREEN, STILL_FOR, app_identifiers, as_ada, every_app_stopped, first_screen_that, settled,
    timeless, until_logged_in,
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

/// The theme's cursor the compositor shows where no client sets one, as
/// the machine holds it: Adwaita's `default`, where Debian's
/// adwaita-icon-theme lays it (`atomos_compositor::cursor`'s `THEME` and
/// `NAME`).
const THEME_S_POINTER: &str = "/usr/share/icons/Adwaita/cursors/default";

/// The theme's image shown at a scale of 1 (`atomos_compositor::cursor`'s
/// `SIZE`, the desktop machine's), as the compositor's own reader of the
/// theme reads it, `atomos_compositor::cursor::read`: made once on a build
/// VM from Debian's adwaita-icon-theme, the file the machine holds at
/// [`THEME_S_POINTER`] -- the file's SHA-256 beside it, which the machine's
/// file is held to -- so that this crate links neither the compositor, a
/// program (§5d rule 4), nor a reader of the format of its own (the
/// coordinator, 2026-12-31). Where the theme moves, the machine's file
/// differs and the test says so: the file is made again as its head says.
const THEME_S_IMAGE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/pointer/adwaita-default-24.txt"
);

/// The theme's image as the compositor lays it on the cursor plane: its
/// size, its hotspot and its pixels, four bytes each in memory's order --
/// ARGB8888, premultiplied, blue first -- rows without padding.
#[derive(Debug)]
struct LaidImage {
    /// Its width in pixels.
    width: usize,
    /// Its height in pixels.
    height: usize,
    /// Where the pointer's point is, from its top left corner.
    hotspot: (usize, usize),
    /// Its pixels.
    pixels: Vec<u8>,
}

/// The image [`THEME_S_IMAGE`] keeps, and the SHA-256 of the theme's file it
/// was read from: lines `sha256 <hex>`, `size <width> <height>`,
/// `hotspot <column> <row>`, then a line of each row's pixels in
/// hexadecimal; a line from `#` on is a comment.
fn laid_image(kept: &str) -> (LaidImage, String) {
    let mut lines = kept.lines().filter(|line| !line.starts_with('#'));
    let mut field = |name: &str| -> String {
        let line = lines.next().unwrap_or_default();
        line.strip_prefix(name)
            .unwrap_or_else(|| panic!("{line:?} is no line {name:?}"))
            .to_owned()
    };
    let digest = field("sha256 ");
    let numbers = |text: String| -> Vec<usize> {
        text.split_whitespace()
            .map(|number| number.parse().expect("a number"))
            .collect()
    };
    let size = numbers(field("size "));
    let hotspot = numbers(field("hotspot "));
    let pixels: Vec<u8> = lines
        .flat_map(|row| {
            atomos_hexadecimal::decode::<Vec<u8>>(row)
                .unwrap_or_else(|why| panic!("a row of pixels: {}", atomos_error::said(&why)))
        })
        .collect();
    let image = LaidImage {
        width: size[0],
        height: size[1],
        hotspot: (hotspot[0], hotspot[1]),
        pixels,
    };
    assert_eq!(
        image.pixels.len(),
        image.width * image.height * 4,
        "the pixels of a {}x{} image",
        image.width,
        image.height
    );
    (image, digest)
}

/// How many pixels of the cursor `sent` -- QEMU's VNC server's, of the
/// cursor plane -- are not the theme's `image` as the compositor lays it
/// there: at the plane's top left, transparent around it, handed on with
/// the plane's rows from its bottom ([`at_in_the_theme`]). The file's
/// pixels are ARGB8888 in memory, premultiplied, blue first, as the
/// compositor draws them (`atomos_compositor::cursor::read`); QEMU's
/// server shows a pixel whose alpha's high bit is set, so a pixel is the
/// theme's where both show it in the same colour, or neither does.
fn differing_from_the_theme(sent: &Cursor, image: &LaidImage) -> usize {
    sent.pixels
        .iter()
        .enumerate()
        .filter(|(at, pixel)| match theme_s(sent, image, *at) {
            Some([blue, green, red, alpha]) if alpha >= 128 => **pixel != [red, green, blue, 255],
            _ => pixel[3] != 0,
        })
        .count()
}

/// The pixel of the theme's `image`, blue, green, red and alpha, that the
/// plane's pixel `at` of `sent` shows: the image's at the same column and
/// at the row as far from the image's top as `at` is from the plane's
/// bottom; none outside it.
fn theme_s(sent: &Cursor, image: &LaidImage, at: usize) -> Option<[u8; 4]> {
    let (width, height) = (image.width, image.height);
    let (column, row) = (at % sent.width, sent.height - 1 - at / sent.width);
    let start = (row * width + column) * 4;
    let pixel = (column < width && row < height)
        .then(|| image.pixels.get(start..start + 4))
        .flatten()?;
    <[u8; 4]>::try_from(pixel).ok()
}

/// The pointer's image QEMU's VNC server sent of `machine`'s cursor plane,
/// the pointer over the bare background, held to its theme's image at a
/// scale of 1 ([`THEME_S_IMAGE`]): its hotspot the image's, and every pixel
/// the image's ([`differing_from_the_theme`]) -- the theme's file the
/// machine holds, read by root at `port` with `root`'s key, the very file
/// the image was read from.
fn the_pointer_is_the_theme_s(machine: &Machine, port: u16, root: &Path) {
    let sent = machine
        .pointer()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)))
        .unwrap_or_else(|| panic!("QEMU's VNC server sent no image of the pointer"));
    let kept = std::fs::read_to_string(THEME_S_IMAGE)
        .unwrap_or_else(|why| panic!("{THEME_S_IMAGE}: {why}"));
    let (image, digest) = laid_image(&kept);
    let held = as_root(port, root, &format!("sha256sum {THEME_S_POINTER}"));
    assert_eq!(
        held.split_whitespace().next(),
        Some(digest.as_str()),
        "the machine's {THEME_S_POINTER} is not the file {THEME_S_IMAGE} was read from: make          it again as its head says"
    );
    let hotspot = image.hotspot;
    println!(
        "the pointer QEMU sent: {}x{} at {:?}; the theme's: {}x{} at {hotspot:?}",
        sent.width, sent.height, sent.hotspot, image.width, image.height
    );
    assert_eq!(
        sent.hotspot, hotspot,
        "the pointer's hotspot is not its theme's"
    );
    let differing = differing_from_the_theme(&sent, &image);
    assert_eq!(
        differing,
        0,
        "{differing} pixel(s) of the pointer on its plane are not its theme's; shown (#) \
         and not (.), the plane's beside the theme's as it is held there, row by row:\n{}",
        side_by_side(&sent, &image)
    );
}

/// The cursor `sent` beside the theme's `image`, row by row as the plane
/// shows them -- a pixel shown `#`, one not `.` -- the plane's first and
/// the theme's as [`differing_from_the_theme`] holds it there: what a
/// failure shows, so that a flipped, moved or recoloured image is told
/// from another.
fn side_by_side(sent: &Cursor, image: &LaidImage) -> String {
    (0..sent.height)
        .map(|row| {
            let at = |column: usize| row * sent.width + column;
            let plane: String = (0..sent.width)
                .map(|column| {
                    sent.pixels
                        .get(at(column))
                        .map_or('.', |pixel| marked(pixel[3]))
                })
                .collect();
            let theme: String = (0..sent.width)
                .map(|column| {
                    theme_s(sent, image, at(column)).map_or('.', |pixel| marked(pixel[3]))
                })
                .collect();
            format!("{plane} {theme}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `#` where an alpha `alpha` is shown, `.` where not.
const fn marked(alpha: u8) -> char {
    if alpha >= 128 { '#' } else { '.' }
}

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
/// as QEMU's VNC server left it once it sent no change for
/// [`STILL_FOR`], the screen still: every frame drawn for the move is on
/// it, a frame on the GPU taking milliseconds. A screen
/// still changing a [`Timeout::Answer`] after the move fails the test.
fn moved_through(machine: &Machine, mut seen: impl FnMut((u32, u32), Picture)) {
    for point in POINTS {
        atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), point, SCREEN)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let deadline = Instant::now() + Timeout::Answer.duration();
        while machine
            .screen_changed(Instant::now() + STILL_FOR)
            .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)))
            .is_some()
        {
            assert!(
                Instant::now() < deadline,
                "the screen still changed {:?} after the pointer moved to {point:?}",
                Timeout::Answer.duration()
            );
        }
        let shown = machine
            .shown()
            .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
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
    the_pointer_is_the_theme_s(machine, port, root);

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

#[test]
fn the_pointer_is_held_to_its_theme_s_image_on_the_plane_and_to_nothing_else() {
    // Requirement: the cursor QEMU sends of the plane is the theme's image
    // at its top left, transparent around it, its rows from the plane's
    // bottom, a pixel shown where its alpha's high bit is set (review
    // finding 6; measured on atomos-build7, 2026-12-30). Technique:
    // equivalence classes -- the image itself on a plane larger than it,
    // a pixel of another colour, a pixel shown that the image leaves
    // translucent and one outside it, the image laid from the plane's top,
    // a blank plane; alpha 128 shown and 127 not. Oracle: the image's own
    // pixels, blue first.
    // Blue, green, red, alpha: whole, whole; half, under half -- kept as
    // the image of the theme is kept.
    let (image, digest) = laid_image(
        "# a comment\nsha256 00ff\nsize 2 2\nhotspot 1 0\n010203ff040506ff\n070809800a0b0c7f\n",
    );
    assert_eq!(digest, "00ff");
    assert_eq!((image.width, image.height, image.hotspot), (2, 2, (1, 0)));
    let plane = |pixels: Vec<[u8; 4]>| Cursor {
        width: 3,
        height: 2,
        hotspot: (1, 0),
        pixels,
    };
    // The image's second row on the plane's first, its first on the last.
    let theirs = vec![
        [9, 8, 7, 255],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [3, 2, 1, 255],
        [6, 5, 4, 255],
        [0, 0, 0, 0],
    ];
    assert_eq!(differing_from_the_theme(&plane(theirs.clone()), &image), 0);
    let mut recoloured = theirs.clone();
    recoloured[4] = [6, 5, 5, 255];
    assert_eq!(differing_from_the_theme(&plane(recoloured), &image), 1);
    let mut shown = theirs.clone();
    shown[1] = [12, 11, 10, 255];
    shown[2] = [1, 1, 1, 255];
    assert_eq!(differing_from_the_theme(&plane(shown), &image), 2);
    let from_the_top = vec![
        [3, 2, 1, 255],
        [6, 5, 4, 255],
        [0, 0, 0, 0],
        [9, 8, 7, 255],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
    ];
    assert_eq!(differing_from_the_theme(&plane(from_the_top), &image), 4);
    assert_eq!(
        differing_from_the_theme(&plane(vec![[0, 0, 0, 0]; 6]), &image),
        3
    );
    assert_eq!(side_by_side(&plane(theirs), &image), "#.. #..\n##. ##.");
}
