// SPDX-License-Identifier: Apache-2.0

//! A desktop on a monitor whose density asks for a scale above 1 (roadmap
//! M22.9; the compositor's porting record D-40): the monitor told the
//! machine's virtio GPU as a person's monitor tells its computer -- its
//! mode and its size, which QEMU makes its EDID of -- so that the
//! compositor chooses the scale from the density on the KMS path, as on
//! the test laptop, and draws the scene at it there.
//!
//! **The monitor.** [`DENSE`] is 1920 by 1200 pixels on 300 by 190
//! millimetres, 161.95 pixels an inch along its diagonal -- no maker's
//! model, a density chosen for the logical area below -- on a desk, whose
//! target is 110 (`atomos_compositor::monitor::DESK_DENSITY`),
//! so that of the scales of whole 120ths that divide its mode -- 1.25,
//! 1.333, 1.5, 1.6 near it -- 1.5 brings the density a person sees nearest
//! the target (107.98, against 121.48 at 1.333 and 101.23 at 1.6). Its
//! logical area is 1280 by 800, the very size every reference of the
//! desktop's apps is taken on at a scale of 1, a machine's screen at
//! `atomos_qemu::machine::MODE` (`tests/golden/desktop/`): an app is placed
//! at the same logical place on both, so that the reference at 1 says where
//! and how large its window is in logical pixels, and the picture at 1.5 is
//! held to that -- its place and size, never its pixels.
//!
//! **Drawn in software.** This machine alone of the desktop's draws its
//! screen on the guest's processor: its card is QEMU's virtio GPU without
//! 3D, `-display dbus` beside its VNC server, as the monitors it is told
//! come over the D-Bus display alone -- QEMU 10.0.13 refuses `-object
//! dbus-display` (measured on build18, 2026-12-30), and its D-Bus display
//! holds a GL context VNC cannot share, so a 3D card's frames could not be
//! read. Its pictures are therefore its own references, keyed by its own
//! drawer (`tests/golden/desktop-scaled/`, its `drawer.tsv`), never held to
//! the virgl references of the other machines -- which refuse them, the
//! test's breaker -- and the scale itself is the compositor's claim, asked
//! by the machine's test daemon ([`SCALE_CLAIMED`]), so that the test rests
//! on the pictures alone nowhere (the coordinator's ruling of 2026-12-30,
//! (b)). The block 03-monitorframes reads such a machine's frames with 3D.
//! The size is in whole centimetres, as the kernel reads an EDID's. The
//! EDID QEMU 10.0.13 makes of it is the fixture
//! `fuzz/corpus/read_edid/qemu-10.0.13-virtio-gpu-1920x1200-300x190.edid`,
//! read from the machine's kernel on a build VM on 2026-12-25: the claim
//! holds the machine's EDID to it byte for byte, and the compositor's
//! unit tests read 1.5 from it.
//!
//! **The window opened again.** The Calculator is pictured as it opens
//! again from the window it kept, closed by its close button: the way a
//! person's opens, and one way every run. A window opened fresh and one
//! opened again are not drawn alike at the scale, though the compositor
//! tells both the same, message for message, and both are 360 by 374
//! logical pixels (2026-12-25, block scaledqemu: seventeen machines, up to
//! twenty starts in each, their Wayland traffic read): given the size it
//! kept as its default size, GTK draws the window again in part as it is
//! activated -- the display and the keypad --, and the edges of that part
//! between two pixels of the scale come out other than a whole frame's,
//! 354 pixels of the display's and the bottom keys' edges, up to 55 apart;
//! a fresh window, given its default width alone, is not drawn again.
//! The window's close writes the window it kept, so every run pictures
//! the one drawing.
//!
//! **The breaker.** [`PLAIN`], plugged into the same head, is the same
//! mode on 520 by 330 millimetres, 93.4 pixels an inch, for which the
//! compositor chooses 1 and says so: the window is then drawn at its
//! logical size in the monitor's pixels, not at the scale -- the claim's
//! own check, red.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_palette::BACKGROUND;
use atomos_qemu::machine::Monitor;
use atomos_testkit::qemu::{Machine, Said, plain};
use atomos_testkit::screen::{Button, Picture, click, point};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop::{
    BAR_HEIGHT, CLOCK, PARKED, as_ada, as_ada_until, every_app_stopped_below,
    her_settings_for_the_pictures, settled,
};
use super::desktop_apps::{activations, the_session_started};
use super::transfer::monitor;

/// A monitor on a desk whose density asks for a scale of 1.5.
pub(crate) const DENSE: Monitor = Monitor {
    pixels: (1920, 1200),
    millimetres: (300, 190),
};

/// The same mode on a monitor whose density asks for a scale of 1.
const PLAIN: Monitor = Monitor {
    pixels: (1920, 1200),
    millimetres: (520, 330),
};

/// The scale [`DENSE`] asks for, as a ratio: 3 monitor pixels for 2
/// logical ones, 180 120ths.
const SCALE: (usize, usize) = (3, 2);

/// The scale as the compositor says it.
const SAID: &str = "1.5";

/// How far a pixel of a window's body is from the background, at least,
/// in one channel: the window's lightest colours are 220 and more, its
/// shadow at most 12 from the background in each channel -- as the
/// Calculator's reference at 1 shows them --, so the body is told from
/// its shadow by this, wherever the shadow's edge falls.
const BODY: u8 = 32;

/// The app: the Calculator, whose window has buttons a click meets.
const APP: &str = "atomos-calculator";

/// The Calculator's close button, in logical pixels: the middle of the
/// button as its reference at 1 shows it (`tests/golden/desktop/atomos-calculator.ppm.gz`).
const CLOSE: (usize, usize) = (797, 236);

/// The Calculator's 7 key, in logical pixels: the middle of the button
/// as its reference at 1 shows it (`tests/golden/desktop/atomos-calculator.ppm.gz`,
/// the key from 472 to 536 across and 387 to 431 down).
const SEVEN: (usize, usize) = (504, 409);

/// The machine's screen, in its monitor's pixels.
const SCREEN: (u32, u32) = DENSE.pixels;

/// A rectangle of a picture: its left, top, right and bottom edge, the
/// right and the bottom past its last pixel.
type Edges = [usize; 4];

/// The window's body in `picture`: the smallest rectangle holding every
/// pixel further than [`BODY`] from the background -- the window alone, on
/// a screen with no other.
fn body(picture: &Picture) -> Option<Edges> {
    let mut edges: Option<Edges> = None;
    for (at, pixel) in picture.pixels.iter().enumerate() {
        if pixel
            .iter()
            .zip(BACKGROUND)
            .all(|(&have, background)| have.abs_diff(background) <= BODY)
        {
            continue;
        }
        let (x, y) = (at % picture.width, at / picture.width);
        edges = Some(
            edges.map_or([x, y, x + 1, y + 1], |[left, top, right, bottom]| {
                [left.min(x), top.min(y), right.max(x + 1), bottom.max(y + 1)]
            }),
        );
    }
    edges
}

/// A logical length or place in the monitor's pixels at [`SCALE`], the
/// nearer pixel where it falls between two.
const fn scaled(logical: usize) -> usize {
    (logical * SCALE.0 + SCALE.1 / 2) / SCALE.1
}

/// Whether `drawn`, the window's body in the monitor's pixels, is the body
/// `logical` of its window at [`SCALE`]: each edge within a pixel of its
/// logical place at the scale. The compositor anchors the window's surface
/// at a whole pixel and the app draws the body inside it at its margin
/// times the scale, which may fall between two pixels (Smithay's rule,
/// `paint::View`; GTK's surface at a fractional scale); a window drawn at
/// another scale is off by more than a pixel at its right and bottom
/// edges -- at 1, 180 and 187 pixels for the Calculator.
fn at_the_scale(drawn: Edges, logical: Edges) -> bool {
    drawn
        .iter()
        .zip(logical)
        .all(|(&edge, logical)| edge.abs_diff(scaled(logical)) <= 1)
}

/// A place or a length of a picture, as QMP's pointer takes it.
fn pixel(at: usize) -> u32 {
    u32::try_from(at).expect("a pixel of a screen")
}

/// The Calculator's identifier, its name on the session bus.
fn calculator() -> &'static str {
    atomos_programs::desktop()
        .into_iter()
        .find(|program| program.name == APP)
        .and_then(|program| program.identifier)
        .map(atomos_namespace::ReverseDomainName::word)
        .expect("the Calculator, an app of the kit with an identifier")
}

/// The references of the desktop's apps at a scale of 1, drawn on a 3D
/// card: where this test reads the place and size of a window.
const AT_ONE: &str = "tests/golden/desktop";

/// This machine's own references, drawn as its drawer draws them (the
/// module's text), with that drawer's `drawer.tsv`.
const ITS_OWN: &str = "tests/golden/desktop-scaled";

/// The reference `name` in the references `directory`.
fn reference(directory: &str, name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(directory)
        .join(format!("{name}.ppm.gz"))
}

/// The operator's test of the machine's configuration -- its project's own
/// claim, asked by its test daemon as it boots -- that the compositor of the
/// person's session said it shows the monitor at [`DENSE`]'s mode and at
/// 1.5: its journal's line of the catalogue's `compositor-monitor-shown`.
/// The compositor runs in ada's session, a scope logind names as it opens
/// it, under her slice `user-36398.slice` (her id, which her name leads to:
/// `tests/qemu/ids_kept.rs`), whose lines `journalctl --unit` reads whole;
/// the journal of `atomos-desktop.service` holds none of the compositor's
/// lines (measured on build7, 2026-12-30).
const SCALE_CLAIMED: &str = "tests:\n  - name: the-monitor-at-its-scale\n    journal: \
    user-36398.slice\n    message_id: 58f3c1622ae14ae3ae7c2d8d7f57601d\n    contains: \
    \"1920x1200 at \"\n  - name: the-monitor-s-scale\n    journal: user-36398.slice\n    \
    message_id: 58f3c1622ae14ae3ae7c2d8d7f57601d\n    contains: \", scale 1.5\"\n";

/// The claims of [`SCALE_CLAIMED`], as the daemon names them.
pub(crate) const THE_SCALE_S_CLAIMS: [&str; 2] = [
    "tests:the-monitor-at-its-scale",
    "tests:the-monitor-s-scale",
];

/// What the machine's configuration says after its desktop block: the
/// claims of the monitor's mode and scale ([`SCALE_CLAIMED`]).
#[must_use]
pub(crate) const fn its_claims() -> &'static str {
    SCALE_CLAIMED
}

/// The screen `machine` showed held to its own reference `name`, which
/// `ATOMOS_BLESS=1` writes, the bar's clock left out ([`clock_left_out`]),
/// under the drawer of its pictures ([`super::desktop_drawn::held_as_drawn`]).
fn held_to_its_reference(machine: &Machine, shown: &Picture, name: &str) {
    let reference = reference(ITS_OWN, name);
    let held = super::desktop_drawn::held_as_drawn(machine, &clock_left_out(shown), &reference);
    assert!(
        held.holds(),
        "the screen is not {}: {held}; look at it with ATOMOS_BLESS=1",
        reference.display()
    );
}

/// `shown` without the bar's clock at [`SCALE`]: the date and the time of
/// day, which no reference can hold, painted black on the black bar, as
/// `desktop::timeless` leaves out [`CLOCK`] at the scale of 1.
fn clock_left_out(shown: &Picture) -> Picture {
    let [left, top, right, bottom] = CLOCK.map(scaled);
    let mut shown = shown.clone();
    for row in top..bottom.min(shown.height) {
        for column in left..right.min(shown.width) {
            shown.pixels[row * shown.width + column] = [0, 0, 0];
        }
    }
    shown
}

/// The EDID QEMU 10.0.13 makes of [`DENSE`], as the machine's kernel
/// hands it over (the module's fixture).
const DENSE_EDID: &[u8] = include_bytes!(
    "../../../../fuzz/corpus/read_edid/qemu-10.0.13-virtio-gpu-1920x1200-300x190.edid"
);

/// The EDID the machine's kernel read of the virtio GPU's monitor, from
/// its connector in sysfs, read by `ada`: byte for byte the fixture QEMU
/// made of [`DENSE`] ([`DENSE_EDID`]).
fn the_monitor_s_edid_says_it(port: u16, key: &Path) {
    let read = as_ada(
        port,
        key,
        "od -An -v -tx1 /sys/class/drm/card*-Virtual-1/edid",
        "no EDID of the monitor",
    );
    let edid: String = read.split_whitespace().collect();
    assert_eq!(
        edid,
        atomos_hexadecimal::encode(DENSE_EDID),
        "the monitor's EDID"
    );
}

/// The compositor chose [`SAID`] for the virtio GPU's monitor, and said so
/// as it came to show it, with its mode: its line.
pub(crate) fn the_compositor_chose_the_scale(machine: &Machine) -> String {
    the_compositor_said_the_scale(machine, 0, SAID)
}

/// The compositor's line of the virtio GPU's monitor, shown at its mode,
/// the first said after the first `since` lines of what the machine said:
/// it ends in the scale `scale`.
fn the_compositor_said_the_scale(machine: &Machine, since: usize, scale: &str) -> String {
    let mode = format!(", {}x{} at ", SCREEN.0, SCREEN.1);
    let chosen = format!(", scale {scale}");
    let shown = |line: &str| line.contains("Virtual-1: ") && line.contains(&mode);
    let said = plain(&machine.waiting_for(
        &format!("the compositor's mode of Virtual-1 at the scale {scale}"),
        Timeout::Boot.duration(),
        |said| plain(said).lines().skip(since).any(shown),
    ));
    let line = said
        .lines()
        .skip(since)
        .find(|line| shown(line))
        .unwrap_or_else(|| panic!("the monitor was never shown:\n{}", tail(&said)));
    assert!(line.ends_with(&chosen), "{line}");
    line.to_owned()
}

/// That `machine` said, past its line `since`, that the Calculator's unit
/// `unit` started -- waited for, within [`Timeout::Boot`].
fn the_calculator_started_again(machine: &Machine, unit: &str, since: usize) {
    let again = format!("Started {unit}");
    let opened = |said: &Said| {
        plain(said)
            .lines()
            .skip(since)
            .any(|line| line.contains(&again))
    };
    let heard = machine.waiting_for(
        "the Calculator opened again",
        Timeout::Boot.duration(),
        opened,
    );
    assert!(
        opened(&heard),
        "the Calculator was not opened again:\n{}",
        tail(&plain(&heard))
    );
}

/// On [`DENSE`] -- the EDID the kernel read QEMU's of it --, the Calculator,
/// started alone, closed by its close button and opened again from the
/// window it kept (the module's text), draws its window at its
/// logical size and place -- those of its reference at 1 -- in the
/// monitor's pixels at 1.5; the screen, at the monitor's size, is held to
/// its reference at the scale; a click on its 7 key, where the key is
/// at the scale, types a 7; and on [`PLAIN`], plugged into the same head,
/// the compositor chooses 1 and says so, and the same window is drawn at
/// its logical size in the monitor's pixels, not at the scale.
pub(crate) fn an_app_is_drawn_at_the_scale_and_its_keys_are_where_they_are_drawn(
    machine: &mut Machine,
    port: u16,
    key: &Path,
) {
    the_session_started(port, key);
    the_monitor_s_edid_says_it(port, key);
    her_settings_for_the_pictures(machine, port, key);
    let empty = every_app_stopped_below(machine, port, key, scaled(BAR_HEIGHT));
    assert_eq!((pixel(empty.width), pixel(empty.height)), SCREEN);
    let at_one =
        atomos_testkit::screen::reference(&reference(AT_ONE, APP), "every_app_draws's own")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let logical = body(&at_one).expect("the Calculator's window in its reference");
    // The pointer parked off where the window comes, as the references
    // have it: a window mapped under the pointer is hovered, and what it
    // shows then hangs on when it heard of the pointer.
    let parked = (
        pixel(scaled(PARKED.0 as usize)),
        pixel(scaled(PARKED.1 as usize)),
    );
    point(&mut monitor(machine), parked, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = atomos_app_id::app_unit(calculator());
    as_ada(port, key, &activations(&[calculator()]), "no Calculator");
    let _opened = drawn(machine, "the Calculator, opened");
    // Closed by its close button, which writes the window it keeps, its
    // unit ended -- an app the person closed stays closed (R22.63) -- and
    // opened again by its name on the session bus, the pointer parked
    // before it comes back.
    let since = machine.said().lines().count();
    let mut closing = monitor(machine);
    let close = (pixel(scaled(CLOSE.0)), pixel(scaled(CLOSE.1)));
    click(&mut closing, close, SCREEN, Button::Left, 1)
        .and_then(|()| point(&mut closing, parked, SCREEN))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(closing);
    as_ada_until(
        port,
        key,
        &format!("systemctl --user is-active {unit} || true"),
        "the Calculator's unit, ended once it was closed",
        |state| state.trim() != "active" && state.trim() != "deactivating",
    );
    as_ada(
        port,
        key,
        &activations(&[calculator()]),
        "the Calculator not opened again",
    );
    the_calculator_started_again(machine, &unit, since);
    // Shown without the focus, as a window an app shows of its own: the
    // person gives it -- Alt+Tab, which with one app open chooses it -- and
    // it is held to its reference as she sees it.
    let _unfocused = drawn(machine, "the Calculator shown again");
    machine
        .press_together(&["alt", "tab"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let shown = drawn(machine, "the Calculator at 1.5");
    let window = body(&shown).expect("the Calculator's window");
    println!("the Calculator's window: {logical:?} logical, {window:?} on the monitor");
    assert!(
        at_the_scale(window, logical),
        "the Calculator's window is at {window:?}, not {logical:?} at {SAID}"
    );
    held_to_its_reference(machine, &shown, "atomos-calculator-at-1.5");
    // Its 7 key, clicked where it is drawn, the pointer then parked off
    // the window, as the references have it.
    let seven = (pixel(scaled(SEVEN.0)), pixel(scaled(SEVEN.1)));
    // One connection for the click and the parking, let go before the
    // screen is asked for: QEMU's QMP serves one client at a time.
    let mut clicking = monitor(machine);
    click(&mut clicking, seven, SCREEN, Button::Left, 1)
        .and_then(|()| point(&mut clicking, parked, SCREEN))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(clicking);
    held_to_its_reference(
        machine,
        &settled(machine, "a 7 typed"),
        "atomos-calculator-at-1.5-seven",
    );
    // The breaker: a monitor whose density asks for 1, plugged into the
    // same head.
    let since = machine.said().lines().count();
    machine.plug(0, &PLAIN);
    let rescaled = the_compositor_said_the_scale(machine, since, "1");
    println!("{rescaled}");
    let broken = drawn(machine, "the Calculator at 1");
    let window = body(&broken).expect("the Calculator's window");
    println!("on a monitor of a scale of 1, the Calculator's window: {window:?}");
    assert_eq!(
        (window[2] - window[0], window[3] - window[1]),
        (logical[2] - logical[0], logical[3] - logical[1]),
        "at 1, the window is its logical size in the monitor's pixels"
    );
    assert!(
        !at_the_scale(window, logical),
        "at 1, the window is drawn as at {SAID}: {window:?}"
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {unit}"),
        "no stop",
    );
    refused_as_another_drawer_s(machine);
}

/// The breaker of the references' key: this machine's pictures held to the
/// references of the 3D card's machines are refused, as drawn by another
/// drawer than theirs -- never held, never passed by.
fn refused_as_another_drawer_s(machine: &Machine) {
    let theirs = Path::new(env!("CARGO_MANIFEST_DIR")).join(AT_ONE);
    match atomos_testkit::screen::recorded_for(&theirs, &super::desktop_drawn::drawer(machine)) {
        Err(refused @ atomos_testkit::screen::Error::OtherDrawer { .. }) => {
            println!(
                "held to the 3D card's references: {}",
                atomos_error::said(&refused)
            );
        }
        other => panic!(
            "this machine's pictures were not refused by the 3D card's references: {other:?}"
        ),
    }
}

/// The screen once it is still and shows a window, `what`.
fn drawn(machine: &Machine, what: &str) -> Picture {
    let shown = settled(machine, what);
    assert!(
        shown.share_of(BACKGROUND, 2) < 0.95,
        "{what}: no window\n{}",
        tail(&plain(&machine.said()))
    );
    shown
}
