// SPDX-License-Identifier: Apache-2.0

//! Kiosks touched (roadmap M22.425): the hardware harness's touchpad of up
//! to four fingers, made through the machine's uinput and read by the
//! kiosk's compositor through libinput, plays scrolling, a pinch, a hold and
//! swipes of three and four fingers -- in a kiosk of a GTK 4 program, which
//! hears every one, the swipes the desktop would take among them, and in a
//! kiosk of a page, which Chromium zooms as the fingers part
//! (`acceptance::gestures` says how each is read).

use atomos_testkit::qemu::workspace;
use atomos_testkit::served::Served;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::gestures::{
    PINCHED_PAGE, a_kiosk_of_a_gtk_window, a_kiosk_of_the_page, a_pinch_zooms_a_kiosk_s_page,
    every_gesture_reaches_a_kiosk_s_program,
};
use crate::acceptance::kiosk_session::{OneProgram, a_kiosk_of, reachable};

/// The kiosk reached by root, once the claims its machine runs at boot --
/// those that stop and start its units among them -- are told.
fn after_its_claims(kiosk: &OneProgram) {
    reachable(kiosk);
    let _ = kiosk
        .machine
        .until(&["TESTD summary"], Timeout::Boot.duration());
}

#[test]
fn a_kiosk_s_program_hears_every_gesture_of_a_touchpad_through_libinput() {
    // Technique: an end-to-end example (roadmap M22.425). Oracle: what the
    // program heard, libwayland's record of it in the journal -- each
    // swipe among it, as a kiosk's program has every gesture.
    let at = workspace();
    let kiosk = a_kiosk_of(&at, &a_kiosk_of_a_gtk_window());
    after_its_claims(&kiosk);
    every_gesture_reaches_a_kiosk_s_program(&kiosk);
}

#[test]
fn a_kiosk_s_page_pinched_on_a_touchpad_is_zoomed_by_its_browser() {
    // Technique: an end-to-end example (roadmap M22.425). Oracle: the
    // page's colour on the screen, which its script sets by its visual
    // viewport's scale.
    let at = workspace();
    let served_from = at.join("served");
    std::fs::create_dir_all(&served_from).expect("a directory to serve");
    std::fs::write(served_from.join("pinched.html"), PINCHED_PAGE).expect("the page");
    let served = Served::start(&served_from);
    let kiosk = a_kiosk_of(&at, &a_kiosk_of_the_page(&served.url("pinched.html")));
    after_its_claims(&kiosk);
    a_pinch_zooms_a_kiosk_s_page(&kiosk);
    assert!(served.fetched("pinched.html") >= 1, "the page was fetched");
}
