// SPDX-License-Identifier: Apache-2.0

//! A page's pointer lock in a kiosk (roadmap M22.373): Chromium, asked by a
//! click on the page for `requestPointerLock()`, locks the pointer through
//! the compositor's pointer-constraints, and reads the mouse's motion as
//! `movementX` and `movementY` through its relative-pointer; Escape lets
//! the lock go. The page says each step as its colour
//! (`fixtures/kiosk/kiosk-locked.html`), which the test reads off the
//! guest's screen.
//!
//! The mouse is the hardware harness's virtual one, made through the
//! machine's `/dev/uinput` and read by the compositor through libinput as
//! any mouse is: the harness's `pointer-motions` claim plays it, a step of
//! four pixels one way and back, its given number of times, and records
//! each played -- a record that is not recorded is the harness's red, said
//! as such, never the page's. While the lock holds, QEMU's absolute pointer
//! is moved far off too: a lock keeps the pointer where it was, so the
//! first motion after Escape is heard where the lock began.

use atomos_hardware_harness::record::Verdict;
use atomos_testkit::screen::{Button, click, point};

use super::desktop::{CENTRE, SCREEN};
use super::harness::{the_harness_asked, the_harness_put_on};
use super::kiosk::on_the_screen;
use super::kiosk_session::OneProgram;

/// The page a kiosk shows, whose colour says how far its lock went.
pub(crate) const LOCKED_PAGE: &str = include_str!("../fixtures/kiosk/kiosk-locked.html");

/// Waiting for the click that asks for the lock.
const WAITING: [u8; 3] = [0x20, 0x60, 0xa0];

/// The lock held, no motion heard yet.
const LOCKED: [u8; 3] = [0xa0, 0xa0, 0x20];

/// The lock held and the mouse's motion heard through it.
const MOVED: [u8; 3] = [0x20, 0xa0, 0x40];

/// The lock let go of.
const RELEASED: [u8; 3] = [0x80, 0x30, 0xa0];

/// The first motion after it heard where the lock began.
const STILL: [u8; 3] = [0x40, 0xc0, 0xc0];

/// How many steps the harness moves the mouse each time: four pixels each,
/// 80 of motion, five times what the page waits for.
const STEPS: u32 = 20;

/// Where QEMU's absolute pointer is moved while the lock holds: far from
/// the centre, where the lock began.
const FAR_OFF: (u32, u32) = (100, 100);

/// The harness's virtual mouse moved [`STEPS`] times on the machine reached
/// through `port` by root's `root` key, its program put there before: every
/// step played, or the harness's own words why not.
fn the_mouse_moved(port: u16, root: &std::path::Path) {
    let record = the_harness_asked(port, root, &format!("pointer-motions --samples {STEPS}"));
    assert_eq!(
        (
            record.verdict,
            record.measures.first().map(|measure| measure.value)
        ),
        (Verdict::Recorded, Some(i64::from(STEPS))),
        "the harness's mouse did not play its motions -- its words: {:?}",
        record.evidence
    );
}

/// The page's pointer locked, moved and let go of on the kiosk `kiosk` of
/// [`LOCKED_PAGE`] (`gestures::a_kiosk_of_the_page`): the click locks it;
/// the mouse's motion reaches the page through the lock while QEMU's
/// absolute pointer, moved far off, moves nothing; Escape lets it go; and
/// the first motion after it is heard where the lock began.
pub(crate) fn a_page_locks_the_pointer_hears_the_mouse_and_lets_go_at_escape(kiosk: &OneProgram) {
    on_the_screen(&kiosk.machine, WAITING, "the page, waiting for a click", "");
    the_harness_put_on(kiosk.port, &kiosk.root);
    // QMP serves one client at a time: a connection for each act, closed
    // before the next, as `Machine::press` makes its own.
    let monitor = || {
        kiosk
            .machine
            .monitor()
            .unwrap_or_else(|error| panic!("QMP: {}", atomos_error::said(&error)))
    };
    click(&mut monitor(), CENTRE, SCREEN, Button::Left, 1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    on_the_screen(&kiosk.machine, LOCKED, "the page, its pointer locked", "");
    point(&mut monitor(), FAR_OFF, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    the_mouse_moved(kiosk.port, &kiosk.root);
    on_the_screen(
        &kiosk.machine,
        MOVED,
        "the page, the mouse's motion heard through the lock",
        "",
    );
    kiosk
        .machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    on_the_screen(&kiosk.machine, RELEASED, "the page, its lock let go of", "");
    the_mouse_moved(kiosk.port, &kiosk.root);
    on_the_screen(
        &kiosk.machine,
        STILL,
        "the page, the pointer heard where the lock began",
        "",
    );
}
