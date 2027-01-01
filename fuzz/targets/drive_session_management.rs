// SPDX-License-Identifier: Apache-2.0

//! xdg-session-management, driven from a client's side (§7: every parser
//! boundary; decision 0361): the requests of `xdg_session_manager_v1`,
//! `xdg_session_v1` and `xdg_toplevel_session_v1` -- with `wl_compositor`
//! and xdg-shell, whose windows a session names -- each well framed on an
//! object the client holds but with arguments of any value, read from the
//! input by `atomos_wayland_harness::wire`; and the reference compositor's
//! acts between them, which configure each window -- telling one named to
//! be restored so first -- and keep every session it made until it is
//! removed, so that a session asked for again is restored. Whatever they
//! are, the compositor serves the request or ends the client with a
//! protocol error of an interface the client holds -- never a panic --;
//! every window named is named in a session in use, under a name no other
//! window of that session alive has; no session is in use twice; and a
//! second client of the display is still served.
//!
//! Sessions are asked for new, again by their ids and by any other,
//! replaced, destroyed and removed; windows of any state are added to them
//! and named to be restored, renamed and removed under names of any
//! length. The names and ids are any application's: its windows' names
//! and its sessions' ids, which the compositor keeps across its starts.
//!
//! Its seeds are a window named to be restored, told so with its first
//! configure, renamed and removed, and its session removed; a session
//! asked for again by its id; a second window given the first's name; and
//! a session made after an earlier one was removed, whose id the harness
//! once made again while the latest was in use (2026-12-29); and the 49
//! inputs AFL found that fault by in 210 s on 2026-12-29
//! (`2026-12-29-<n>.bin`, archreview-r115), the shortest its first -- a
//! later run of the same length found none (archreview-r122), so the seeds
//! are what holds the case, with the server's own refusal of an id in use
//! (`atomos_wayland::session_management`).
//!
//! Checksums: none.

use atomos_wayland::access::Access;
use atomos_wayland_harness::wire::{Driver, Ending};

/// The interfaces a client of the protocol holds or makes: xdg-shell's
/// positioner and popup among them, made from what it binds.
const HELD: [&str; 11] = [
    "wl_display",
    "wl_compositor",
    "wl_surface",
    "xdg_wm_base",
    "xdg_positioner",
    "xdg_surface",
    "xdg_popup",
    "xdg_toplevel",
    "xdg_session_manager_v1",
    "xdg_session_v1",
    "xdg_toplevel_session_v1",
];

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(
        Access::Public,
        &["wl_compositor", "xdg_wm_base", "xdg_session_manager_v1"],
    )
    .expect("the harness");
    let ending = driver.run(data);
    if let Ending::Ended(Some((interface, _code))) = &ending {
        assert!(
            HELD.contains(&interface.as_str()),
            "an error of {interface}, which the client never held"
        );
    }
    let harness = driver.harness();
    let in_use = harness.sessions.in_use();
    for (index, id) in in_use.iter().enumerate() {
        assert!(!in_use[..index].contains(id), "{id} in use twice");
    }
    let mut names = Vec::new();
    for toplevel in harness
        .toplevels
        .iter()
        .filter(|toplevel| toplevel.is_alive())
    {
        if let Some(named) = toplevel.session_name() {
            assert!(
                in_use.contains(&named.session),
                "a window named in {}, which is in use no more",
                named.session
            );
            let name = (named.session, named.name);
            assert!(!names.contains(&name), "two windows named {name:?}");
            names.push(name);
        }
    }
    assert!(driver.is_still_serving(), "a second client was not served");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
