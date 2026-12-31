// SPDX-License-Identifier: Apache-2.0

//! A kiosk's page locks the pointer (roadmap M22.373): Chromium's
//! `requestPointerLock()` through the compositor's pointer-constraints,
//! the mouse's motion through its relative-pointer while the pointer stays
//! where it was locked, and Escape letting it go
//! (`acceptance::pointer_lock` says how each is read).

use atomos_testkit_machines::qemu::workspace;
use atomos_testkit_servers::served::Served;

use crate::acceptance::gestures::a_kiosk_of_the_page;
use crate::acceptance::kiosk_session::{a_kiosk_of, reachable};
use crate::acceptance::pointer_lock::{
    LOCKED_PAGE, a_page_locks_the_pointer_hears_the_mouse_and_lets_go_at_escape,
};

#[test]
fn a_kiosk_s_page_locks_the_pointer_and_reads_the_mouse_s_motion_until_escape() {
    // Technique: an end-to-end example (roadmap M22.373). Oracle: the
    // page's colour on the screen, which its script sets by the lock's
    // state, the motion it heard and where it heard the pointer after.
    let at = workspace();
    let served_from = at.directory("served");
    std::fs::write(served_from.join("locked.html"), LOCKED_PAGE).expect("the page");
    let served = Served::start(&served_from);
    let kiosk = a_kiosk_of(&at, &a_kiosk_of_the_page(&served.url("locked.html"))).session();
    reachable(&kiosk);
    a_page_locks_the_pointer_hears_the_mouse_and_lets_go_at_escape(&kiosk);
    assert!(served.fetched("locked.html") >= 1, "the page was fetched");
}
