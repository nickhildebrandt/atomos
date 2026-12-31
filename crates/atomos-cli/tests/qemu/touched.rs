// SPDX-License-Identifier: Apache-2.0

//! Kiosks touched (roadmap M22.425): the hardware harness's touchpad of up
//! to four fingers, made through the machine's uinput and read by the
//! kiosk's compositor through libinput, plays scrolling, a pinch, a hold and
//! swipes of three and four fingers -- in a kiosk of a GTK 4 program, which
//! hears every one, the swipes the desktop would take among them, and in a
//! kiosk of a page, which Chromium zooms as the fingers part
//! (`acceptance::gestures` says how each is read). And the harness's touch
//! screen and pen (roadmap M22.155) touch and draw on the GTK 4 window,
//! which hears them through `wl_touch` and tablet-v2.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};
use atomos_testkit::served::Served;

use crate::acceptance::gestures::{
    PINCHED_PAGE, a_kiosk_of_a_gtk_window, a_kiosk_of_the_page,
    a_kiosk_s_program_is_touched_and_drawn_on, a_pinch_zooms_a_kiosk_s_page,
    every_gesture_reaches_a_kiosk_s_program,
};
use crate::acceptance::kiosk_session::{a_kiosk_of, reachable};
use crate::acceptance::prober;

/// A kiosk's machine on a VGA card, as `a_kiosk_of` starts it, and the
/// prober standing as its world beside it.
fn a_kiosk_beside_its_world() -> Machines {
    Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE).and(Machines::of(
        1,
        prober::MEMORY,
        Display::None,
    ))
}

#[test]
fn a_kiosk_s_program_hears_every_gesture_of_a_touchpad_through_libinput() {
    // Technique: an end-to-end example (roadmap M22.425). Oracle: what the
    // program heard, libwayland's record of it in the journal -- each
    // swipe among it, as a kiosk's program has every gesture.
    let _machines = qemu::declared(a_kiosk_beside_its_world());
    let at = workspace();
    // Handed out once the claims its machine runs at boot -- those that
    // stop and start its units among them -- are told.
    let kiosk = a_kiosk_of(&at, &a_kiosk_of_a_gtk_window()).session();
    reachable(&kiosk);
    every_gesture_reaches_a_kiosk_s_program(&kiosk);
}

#[test]
fn a_kiosk_s_page_pinched_on_a_touchpad_is_zoomed_by_its_browser() {
    // Technique: an end-to-end example (roadmap M22.425). Oracle: the
    // page's colour on the screen, which its script sets by its visual
    // viewport's scale.
    let _machines = qemu::declared(a_kiosk_beside_its_world());
    let at = workspace();
    let served_from = at.directory("served");
    std::fs::write(served_from.join("pinched.html"), PINCHED_PAGE).expect("the page");
    let served = Served::start(&served_from);
    let kiosk = a_kiosk_of(&at, &a_kiosk_of_the_page(&served.url("pinched.html"))).session();
    reachable(&kiosk);
    a_pinch_zooms_a_kiosk_s_page(&kiosk);
    assert!(served.fetched("pinched.html") >= 1, "the page was fetched");
}

#[test]
fn a_kiosk_s_program_is_touched_and_drawn_on_through_libinput() {
    // Technique: an end-to-end example (roadmap M22.155). Oracle: what the
    // program heard, libwayland's record of it in the journal -- the
    // finger through wl_touch, the pen through tablet-v2.
    let _machines = qemu::declared(a_kiosk_beside_its_world());
    let at = workspace();
    let kiosk = a_kiosk_of(&at, &a_kiosk_of_a_gtk_window()).session();
    reachable(&kiosk);
    a_kiosk_s_program_is_touched_and_drawn_on(&kiosk);
}
